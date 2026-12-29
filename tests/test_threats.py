import json, os, tempfile, time, unittest
from app.alerts import RULES, TEXT, Alerts
from app.config import Config
from app.parse import threat
from app.store import Store
from app.threats import Threats
from tests import test_server as web

EXT, WANIP, CAM = "203.0.113.9", "198.51.100.2", "192.168.9.30"


def ev(src=EXT, dst=WANIP, p=22, s="in", b=1, sp=40000, pr="TCP", x="1stop"):
    return {"k": "fw", "s": s, "b": b, "src": src, "sp": sp, "dst": dst, "p": p, "pr": pr, "x": x, "cc": "", "dom": ""}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.now = 1.8e9
        self.st = Store(os.path.join(self.d.name, "n.db"), clock=lambda: self.now); self.t = self.make()

    def make(self): return Threats(self.st, clock=lambda: self.now, learn=0)
    def tearDown(self): self.st.close(); self.d.cleanup()

    def feed(self, evs, dt=0.1):
        for e in evs: self.now += dt; self.t.add(e)
        return self.t.take()


class Detect(Base):
    def test_a_blocked_port_scan_is_noted_without_any_alert(self):
        self.assertEqual(self.feed(ev(p=100 + i) for i in range(14)), [])
        self.feed([ev(p=500), ev(p=501)]); r, = self.st.threats()
        self.assertEqual((r["kind"], r["src"], r["sev"], r["data"]["count"], r["data"]["open"], r["n"]), ("scan", EXT, "info", 16, [], 16))

    def test_the_same_port_tried_again_is_not_a_scan(self):
        self.feed(ev() for _ in range(200)); self.assertEqual(self.st.threats(), [])

    def test_slow_attempts_out_of_the_window_are_forgotten(self):
        self.feed((ev(p=100 + i) for i in range(40)), dt=60); self.assertEqual(self.st.threats(), [])

    def test_a_scan_that_gets_through_warns_once(self):
        new = self.feed([ev(p=100 + i) for i in range(15)] + [ev(p=443, b=0, x="2in")])
        self.assertEqual([(x["kind"], x["sev"], x["data"]["open"]) for x in new], [("scan", "warn", [443])])
        self.assertEqual(self.feed([ev(p=600), ev(p=443, b=0)]), []); self.assertEqual(len(self.st.threats()), 1)

    def test_late_answers_are_not_a_scan(self):
        self.feed(ev(src="203.0.113.53", sp=53, pr="UDP", p=30000 + i) for i in range(60)); self.assertEqual(self.st.threats(), [])

    def test_an_address_sweep(self):
        self.feed(ev(dst=f"2001:db8::{i:x}", p=445) for i in range(1, 25)); r, = self.st.threats()
        self.assertEqual((r["kind"], r["data"]["port"], r["data"]["count"]), ("sweep", 445, 24))

    def test_an_inner_device_sweeping_is_serious(self):
        new = self.feed(ev(CAM, f"192.168.8.{i}", 80, "lan", 0, x="1") for i in range(1, 30))
        self.assertEqual([(x["kind"], x["src"], x["sev"]) for x in new], [("inner", CAM, "bad")])

    def test_an_inner_device_scanning_one_target(self):
        self.feed(ev(CAM, "192.168.8.2", 20 + i, "lan", 1) for i in range(30)); self.assertEqual(self.st.threats()[0]["kind"], "inner")

    def test_browsing_and_peer_to_peer_are_not_sweeps(self):
        self.feed(ev(CAM, f"203.0.113.{i}", 443, "out", 0, x="1") for i in range(200))
        self.feed(ev(CAM, f"203.0.113.{i % 250}", 10000 + i, "out", 0, x="1") for i in range(400)); self.assertEqual(self.st.threats(), [])

    def test_an_inner_device_sweeping_ssh_outside(self):
        self.feed(ev(CAM, f"203.0.113.{i}", 22, "out", 0, x="1") for i in range(30)); self.assertEqual(self.st.threats()[0]["kind"], "inner")

    def test_netstat_itself_and_trusted_devices_are_left_out(self):
        self.t.trust = {CAM}; self.feed(ev(CAM, f"192.168.8.{i}", 80, "lan", 0) for i in range(1, 30)); self.assertEqual(self.st.threats(), [])

    def test_a_flood_counts_its_sources(self):
        self.t.limits["flood"] = 100
        new = self.feed((ev(f"203.0.113.{i % 50}", p=80) for i in range(150)), dt=.01)
        self.assertEqual([(x["kind"], x["sev"], x["data"]["sources"]) for x in new], [("flood", "bad", 50)])
        self.now += 7200; self.feed((ev(f"203.0.113.{i % 50}", p=80) for i in range(150)), dt=.01)
        self.assertEqual([x["kind"] for x in self.st.threats()], ["flood", "flood"])

    def test_a_risky_destination_is_reported_the_first_time_only(self):
        e = lambda: ev(CAM, EXT, 23, "out", 0, x="3clear")
        self.assertEqual([(x["kind"], x["sev"], x["data"]["dst"], x["data"]["port"]) for x in self.feed([e()])], [("risky", "warn", EXT, 23)])
        self.assertEqual(self.feed([e()]), []); self.t = self.make(); self.assertEqual(self.feed([e()]), []); self.assertEqual(len(self.st.threats()), 1)

    def test_blocked_or_plain_exits_are_not_risky(self):
        self.feed([ev(CAM, EXT, 23, "out", 1), ev(CAM, EXT, 443, "out", 0, x="1")]); self.assertEqual(self.st.threats(), [])

    def test_a_new_installation_learns_before_reporting_destinations(self):
        self.t = Threats(self.st, clock=lambda: self.now, learn=86400); e = lambda d: ev(CAM, d, 23, "out", 0, x="3clear")
        self.assertEqual(self.feed([e(EXT)]), []); self.now += 90000
        self.assertEqual(self.feed([e(EXT)]), []); self.assertEqual(len(self.feed([e("203.0.113.77")])), 1)

    def test_memory_stays_bounded(self):
        self.feed((ev(f"2001:db8::{i:x}", p=80) for i in range(9000)), dt=.001); self.assertLessEqual(len(self.t.seen), 4000)

    def test_findings_can_be_dismissed_and_age_out(self):
        self.feed(ev(p=100 + i) for i in range(20)); r, = self.st.threats(); self.st.threat_done(r["i"], True)
        self.assertEqual((self.st.threats()[0]["done"], self.st.threat_count()), (1, 0))
        self.now += 91 * 86400; self.st.purge(); self.assertEqual(self.st.threats(), [])


class Gateway(Base):
    LINE = ("Dec 27 10:00:00 gw CEF:0|Ubiquiti|UniFi Network|10.1.68|201|Threat Detected and Blocked|7|proto=TCP src=203.0.113.9 spt=4000 "
            "dst=192.168.9.30 dpt=80 act=blocked UNIFIipsSignature=ET SCAN Example Probe UNIFIhost=gw msg=A network intrusion was blocked")

    def test_the_gateway_own_threat_line_is_read(self):
        e = threat(self.LINE); self.assertEqual((e["k"], e["src"], e["dst"], e["p"], e["b"], e["name"]), ("ips", EXT, CAM, 80, 1, "ET SCAN Example Probe"))
        self.assertIsNone(threat("CEF:0|Ubiquiti|UniFi Network|10|400|WiFi Client Connected|1|src=1")); self.assertIsNone(threat("x"))
        self.feed([e]); r, = self.st.threats(); self.assertEqual((r["kind"], r["sev"], r["data"]["name"]), ("ips", "info", "ET SCAN Example Probe"))


class Warn(Base):
    def test_every_finding_has_a_rule_and_its_words(self):
        for k in ("scan", "sweep", "inner", "flood", "risky", "ips"):
            self.assertIn(k, RULES); self.assertIn(k, TEXT["fr"]); self.assertIn(k, TEXT["en"])

    def test_a_finding_becomes_one_alert(self):
        sent = []; a = Alerts(Config(os.path.join(self.d.name, "c.json")), self.st, lambda *x: sent.append(x), clock=lambda: self.now)
        new = self.feed(ev(CAM, f"192.168.8.{i}", 80, "lan", 0, x="1") for i in range(1, 30))
        a.check({"wans": [], "aps": [], "gateway": {}, "new": [], "lan_out": [], "burst": 0, "silent": 0, "sources": {}, "disk": None, "threats": [{**new[0], "name": "Camera"}]})
        self.assertEqual([(s[0], s[1], s[2]["name"]) for s in sent], [("inner", "bad", "Camera")]); self.assertEqual(self.st.alerts()[0]["dev"], CAM)


class Served(unittest.TestCase):
    env, prepare, setUp, tearDown, req = web.Web.env, lambda self, path: None, web.Web.setUp, web.Web.tearDown, web.Web.req

    def test_the_log_feeds_the_page_and_a_finding_can_be_closed(self):
        r, d = self.req("GET", "/api/threats"); self.assertEqual((r.status, json.loads(d)["rows"]), (200, []))
        for i in range(20):
            self.app.syslog._one(time.time(), (f'<13>{time.strftime("%b %e %H:%M:%S")} gw [WAN_LOCAL-D-1] DESCR="Bloquer" IN=eth6 OUT= SRC=203.0.113.9 DST=198.51.100.2 PROTO=TCP SPT=4000 DPT={100 + i} ').encode())
        self.app.watch(); r, d = self.req("GET", "/api/threats"); x, = json.loads(d)["rows"]
        self.assertEqual((x["kind"], x["src"], x["done"]), ("scan", "203.0.113.9", 0))
        self.assertEqual(self.req("POST", "/api/threat", {"i": x["i"], "done": True})[0].status, 200)
        self.assertEqual(json.loads(self.req("GET", "/api/threats")[1])["rows"][0]["done"], 1)
        self.assertEqual(self.req("POST", "/api/threat", {"i": 999, "done": True})[0].status, 400); self.assertEqual(self.req("POST", "/api/threat", {"i": "1", "done": 1})[0].status, 400)

    def test_thresholds_and_known_devices_come_from_the_settings(self):
        self.app.conf.update({"alerts": {"rules": {"scan": {"value": 40}}, "normal": ["192.168.9.30"]}}); self.app.watch()
        self.assertEqual((self.app.threats.limits["scan"], self.app.threats.trust), (40, {"192.168.9.30"}))


if __name__ == "__main__":
    unittest.main()


class Lists:
    """Listes déjà lues : seules les réponses comptent ici."""
    def __init__(self, ips=(), doms=()): self.i, self.d = set(ips), set(doms)
    def ip(self, a): return {"list": "feodo", "why": "Emotet", "date": "2026-12-28"} if a in self.i else None
    def dom(self, d): return {"list": "threatfox", "why": "Remcos", "date": "2026-12-28"} if d in self.d else None


BADIP, BADDOM = "45.66.77.88", "bad.example"


class Listed(Base):
    def make(self):
        t = super().make(); t.intel = Lists([BADIP], [BADDOM]); return t

    def out(self, b=0, dst=BADIP): return ev(src=CAM, dst=dst, p=443, s="out", b=b, x="")
    def dns(self, dom=BADDOM, b=0, nx=False): self.now += 1; self.t.dns(CAM, dom, b, nx); return self.t.take()

    def test_a_connection_to_a_listed_address_is_serious_and_carries_the_proof(self):
        r, = self.feed([self.out()])
        self.assertEqual((r["kind"], r["src"], r["sev"]), ("c2", CAM, "bad"))
        self.assertEqual({k: r["data"][k] for k in ("name", "dst", "port", "list", "why", "date", "blocked")},
                         {"name": BADIP, "dst": BADIP, "port": 443, "list": "feodo", "why": "Emotet", "date": "2026-12-28", "blocked": 0})

    def test_a_blocked_connection_is_only_to_check(self):
        self.assertEqual([r["sev"] for r in self.feed([self.out(b=1)])], ["warn"])

    def test_a_blocked_then_passed_connection_is_announced_again(self):
        self.feed([self.out(b=1)]); r, = self.feed([self.out()])
        self.assertEqual((r["sev"], r["data"]["blocked"]), ("bad", 0))
        self.assertEqual(self.feed([self.out(b=1)]), []); self.assertEqual((r["sev"], r["data"]["blocked"]), ("bad", 0))
        self.assertEqual(len(self.st.threats()), 1)

    def test_a_listed_domain_is_serious_unless_blocked_or_missing(self):
        self.assertEqual([r["sev"] for r in self.dns(nx=True)], ["warn"])
        r, = self.dns(); self.assertEqual((r["kind"], r["sev"], r["data"]["dom"]), ("malware", "bad", BADDOM))

    def test_clean_destinations_and_a_missing_module_say_nothing(self):
        self.assertEqual(self.feed([self.out(dst="8.8.8.8")]) + self.dns("good.example"), [])
        self.t.intel = None
        self.assertEqual(self.feed([self.out()]) + self.dns(), [])

    def test_a_device_said_normal_does_not_hide_a_listed_address_but_a_normal_destination_does(self):
        self.t.trust = {CAM}; self.assertEqual(len(self.feed([self.out()])), 1)
        self.t.normal = {BADIP, BADDOM}; self.now += 2 * 86400
        self.assertEqual(self.feed([self.out()]) + self.dns(), [])

    def test_an_incoming_listed_address_is_counted_without_a_finding(self):
        self.assertEqual(self.feed([ev(src=BADIP), ev(src=BADIP), ev()]), [])
        self.assertEqual(self.t.inbound, 2); self.assertEqual(self.st.threats(), [])


class Replay(Listed):
    def past(self, days=1, b=0, dom="", dst="45.1.1.1", z=""):
        t = int((self.now - days * 86400) * 1000)
        self.st.add({**ev(src=CAM, dst=dst, p=443, s="dns" if dom else "out", b=b, x=""), "k": "dns" if dom else "fw", "t": t, "r": t, "rule": "", "z": z, "redir": 0, "dom": dom, "sure": 1, "ms": None})
        self.st.flush(True); return t

    def test_history_is_compared_after_an_update_with_its_own_date(self):
        t = self.past(3); self.t.replay(); self.assertEqual(self.t.take(), [])
        self.t.intel = Lists(["45.1.1.1"]); self.t.replay(); r, = self.t.take()
        self.assertEqual((r["kind"], r["sev"], r["first"], r["last"], r["n"]), ("c2", "bad", t, t, 1))

    def test_reading_again_adds_nothing_even_after_a_restart(self):
        self.past(3); self.t.intel = Lists(["45.1.1.1"]); self.t.replay(); self.t.take(); self.t.replay()
        self.assertEqual(self.t.take(), [])
        self.t = self.make(); self.t.intel = Lists(["45.1.1.1"]); self.t.replay()
        self.assertEqual((self.t.take(), len(self.st.threats()), self.st.threats()[0]["n"]), ([], 1, 1))

    def test_only_seven_days_are_read_and_missing_domains_stay_moderate(self):
        self.past(8); self.past(1, dom=BADDOM, z="A NXDOMAIN"); self.t.intel = Lists(["45.1.1.1"], [BADDOM]); self.t.replay()
        r, = self.t.take(); self.assertEqual((r["kind"], r["sev"]), ("malware", "warn"))
