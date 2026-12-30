import json, time, unittest
from app.noise import calm, digest, forwarded, home, within
from tests import test_server as web
from tests.test_threats import CAM, EXT, Base, ev

LAN = "192.168.9.30"
inside = lambda ip: ip.startswith("192.168.")


def row(kind="scan", src=EXT, sev="info", n=20, done=0, last=1000, **d):
    return {"i": 1, "kind": kind, "src": src, "sev": sev, "first": 1, "last": last, "n": n, "done": done, "data": d}


class Ports(unittest.TestCase):
    def test_enabled_forwards_give_their_outside_ports(self):
        r = forwarded([{"enabled": True, "dst_port": "80,443"}, {"enabled": True, "dst_port": "5000-5010"}, {"enabled": False, "dst_port": "22"}, {"enabled": True, "dst_port": "x"}, {}])
        self.assertEqual([within(p, r) for p in (80, 443, 5005, 22, 5011)], [True, True, True, False, False])


class Calm(unittest.TestCase):
    def test_only_house_addresses_are_from_home(self):
        self.assertEqual([home(x) for x in ("192.168.9.3", "10.1.2.3", "fd00::1", "203.0.113.9", "8.8.8.8", "")], [True, True, True, False, False, False])

    def test_a_blocked_scan_or_attack_from_internet_is_noise(self):
        for r in (row(open=[]), row("sweep", open=[]), row("ips", blocked=1)):
            self.assertTrue(calm(r, inside), r["kind"])

    def test_what_passed_or_comes_from_home_is_not(self):
        for r in (row(sev="warn", open=[22]), row("ips", "192.168.9.30", blocked=1), row("ips", sev="warn", blocked=0), row("inner", LAN, "bad"), row("flood", "", "bad"), row("c2", LAN, "warn", blocked=1)):
            self.assertFalse(calm(r, inside), r["kind"])

    def test_the_noise_is_told_in_a_few_figures(self):
        l = [row(src="203.0.113.9", ports=[22, 23], n=20), row(src="203.0.113.70", ports=[23, 80], open=[80], n=5, last=9000), row("ips", "198.51.100.4", port=443, n=1, done=1)]
        d = digest(l, {"203.0.113.9": {"cc": "DE"}, "203.0.113.70": {"cc": "DE"}, "198.51.100.4": {"cc": "FR"}})
        self.assertEqual((d["n"], d["src"], d["tries"], d["last"], d["open"]), (3, 3, 26, 9000, [80]))
        self.assertEqual((d["ports"][0], d["cc"], d["nets"][0]), ([23, 2], [["DE", 2], ["FR", 1]], ["203.0.113.0/24", 2]))

    def test_neighbours_in_ipv6_are_grouped_by_their_provider_block(self):
        d = digest([row(src="2001:db8:1::5"), row(src="2001:db8:1:9::7"), row(src="?")], {})
        self.assertEqual(d["nets"][0], ["2001:db8:1::/48", 2])


class Wanted(Base):
    def test_a_scan_that_only_reaches_chosen_ports_is_noise(self):
        self.t.exposed = ((80, 80), (443, 443))
        self.assertEqual(self.feed([ev(p=100 + i) for i in range(16)] + [ev(p=443, b=0)]), [])
        r, = self.st.threats(); self.assertEqual((r["sev"], r["data"]["open"], self.st.threat_count()), ("info", [443], 0))

    def test_another_port_that_lets_it_in_is_still_reported(self):
        self.t.exposed = ((443, 443),)
        new = self.feed([ev(p=100 + i) for i in range(16)] + [ev(p=443, b=0), ev(p=8006, b=0)])
        self.assertEqual([(r["kind"], r["sev"]) for r in new], [("scan", "warn")])

    def test_older_findings_follow_once_the_chosen_ports_are_known(self):
        self.feed([ev(p=100 + i) for i in range(16)] + [ev(p=443, b=0)]); self.feed([ev(src=CAM, dst=f"192.168.9.{i}", p=445, s="lan", b=0) for i in range(60, 90)])
        self.assertEqual(self.st.threat_count(), 2); self.t.expose(((443, 443),))
        self.assertEqual({r["kind"]: r["sev"] for r in self.st.threats()}, {"scan": "info", "inner": "bad"})
        self.assertEqual(self.t.open["scan", EXT, ""]["sev"], "info")

    def test_noise_never_pushes_a_serious_finding_out_of_the_list(self):
        self.st.threat_put({**row("inner", LAN, "bad"), "i": None})
        for i in range(12): self.st.threat_put({**row(src=f"203.0.113.{i}", last=5000 + i), "i": None})
        self.assertIn("inner", [r["kind"] for r in self.st.threats(10)])


class Served(unittest.TestCase):
    env, prepare, setUp, tearDown, req = web.Web.env, lambda self, path: None, web.Web.setUp, web.Web.tearDown, web.Web.req

    def test_the_page_receives_the_noise_apart_and_can_close_many(self):
        for i in range(3): self.app.store.threat_put({**row(src=f"203.0.113.{i}", last=int(time.time() * 1000), ports=[22], open=[]), "i": None})
        self.app.store.threat_put({**row(src="203.0.113.99", last=int((time.time() - 8 * 86400) * 1000), ports=[22], open=[]), "i": None})      # trop ancien pour être montré
        self.app.store.threat_put({**row("inner", LAN, "bad"), "i": None})
        d = json.loads(self.req("GET", "/api/threats")[1])
        self.assertEqual((sum(r["noise"] for r in d["rows"]), d["noise"]["n"], d["show"]), (3, 3, "group"))
        self.assertEqual(self.req("POST", "/api/threat", {"i": [r["i"] for r in d["rows"] if r["noise"]], "done": True})[0].status, 200)
        d = json.loads(self.req("GET", "/api/threats")[1]); self.assertEqual([r["kind"] for r in d["rows"] if not r["done"]], ["inner"])
        for bad in ([], [True], ["1"], list(range(400))):
            self.assertEqual(self.req("POST", "/api/threat", {"i": bad, "done": True})[0].status, 400, bad)

    def test_the_way_to_show_noise_is_a_setting(self):
        self.assertEqual(self.req("POST", "/api/settings", {"alerts": {"noise": "hide"}})[0].status, 200)
        self.assertEqual(json.loads(self.req("GET", "/api/threats")[1])["show"], "hide")
        self.assertEqual(self.req("POST", "/api/settings", {"alerts": {"noise": "x"}})[0].status, 400)


if __name__ == "__main__":
    unittest.main()
