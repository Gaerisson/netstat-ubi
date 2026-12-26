import os, tempfile, time, unittest
from app.net import CertChanged, HttpError
from app.sources import AdGuard, Domains, Geo, HomeAssistant, Retry, Syslog, is_lan
from app.store import Store


def item(t, name="a.example", client="192.168.1.2", reason="NotFilteredNotFound", ip="203.0.113.1", **k):
    return {"time": t, "client": client, "elapsedMs": "12.5", "reason": reason, "question": {"name": name, "type": "A", "class": "IN"},
            "answer": [{"type": "A", "value": ip, "ttl": 60}] if ip else [], "rules": [], **k}


def iso(sec, frac="123456789"):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec)) + f".{frac}Z"


class AdGuardTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.st = Store(os.path.join(self.dir.name, "a.db")); self.now = int(time.time())
        self.log, self.calls = [], []
        self.ag = AdGuard("http://x", "u", "p", self.st, Domains(self.st), fetch=self.fetch)

    def tearDown(self):
        self.st.close(); self.dir.cleanup()

    def fetch(self, path):
        self.calls.append(path)
        from urllib.parse import parse_qs, urlsplit
        older = parse_qs(urlsplit(path).query).get("older_than", ["9"])[0]
        l = [x for x in sorted(self.log, key=lambda x: x["time"], reverse=True) if x["time"] < older][:100]
        return {"data": l, "oldest": l[-1]["time"] if l else ""}

    def rows(self):
        return self.st.snapshot(5000)[1]

    def test_no_duplicate_and_late_answer_is_kept(self):
        self.log = [item(iso(self.now - 5), "a.example")]; self.ag.poll(); self.ag.poll()
        self.log += [item(iso(self.now - 1), "c.example"), item(iso(self.now - 9), "lent.example")]; self.ag.poll()
        self.assertEqual(sorted(e["dom"] for e in self.rows()), ["a.example", "c.example", "lent.example"])

    def test_burst_uses_older_pages(self):
        self.log = [item(iso(self.now - 9), "zero.example")]; self.ag.poll()
        self.log += [item(iso(self.now - 3, f"{i:09d}"), f"d{i}.example") for i in range(250)]; self.ag.poll()
        self.assertEqual(len(self.rows()), 251); self.assertEqual(self.ag.missed, 0)

    def test_verdict_and_rule(self):
        self.log = [item(iso(self.now), "pub.example", reason="FilteredBlackList", ip="0.0.0.0", rules=[{"text": "||pub.example^"}]),
                    item(iso(self.now), "r.example", reason="Rewrite"), item(iso(self.now), "s.example", reason="FilteredSafeSearch")]
        self.ag.poll(); r = {e["dom"]: e for e in self.rows()}
        self.assertEqual([r[d]["b"] for d in ("pub.example", "r.example", "s.example")], [1, 0, 0])
        self.assertIn("||pub.example^", r["pub.example"]["z"]); self.assertEqual(r["pub.example"]["ms"], 12.5)
        self.assertEqual([r[d]["rule"] for d in ("pub.example", "r.example")], ["dns:list", "dns:ok"])

    def test_answer_names_connection(self):
        self.log = [item(iso(self.now))]; self.ag.poll()
        self.assertEqual(self.ag.domains.get("192.168.1.2", "203.0.113.1"), "a.example")
        self.assertEqual(self.ag.domains.get("192.168.1.3", "203.0.113.1"), "")

    def test_malformed_items_do_not_stop(self):
        self.log = [{"time": iso(self.now)}, {"time": "n/a", "question": None}, item(iso(self.now - 1))]; self.ag.poll()
        self.assertEqual(len(self.rows()), 1)

    def test_no_replay_after_restart(self):
        self.log = [item(iso(self.now - 5))]; self.ag.poll()
        ag = AdGuard("http://x", "u", "p", self.st, Domains(self.st), fetch=self.fetch)
        self.log += [item(iso(self.now - 1), "n.example")]; ag.poll()
        self.assertEqual(len(self.rows()), 2)


class RetryTest(unittest.TestCase):
    def test_bad_password_is_not_hammered(self):
        r = Retry(1)
        self.assertGreaterEqual(r.failed(HttpError(401)), 600); self.assertEqual(r.error, "auth")
        self.assertGreaterEqual(r.failed(CertChanged()), 600); self.assertEqual(r.error, "cert")
        r = Retry(1); self.assertEqual([r.failed(OSError("x")) for _ in range(7)], [2, 4, 8, 16, 32, 60, 60])
        r.ok(); self.assertIsNone(r.error); self.assertEqual(r.failed(OSError()), 2); self.assertEqual(r.error, "unreachable")


class HaTest(unittest.TestCase):
    def s(self, i, v, **a): return {"entity_id": i, "state": v, "attributes": a}

    def states(self):
        s, mb = self.s, dict(unit_of_measurement="MB/s")
        return [s("device_tracker.pc", "home", ip="192.168.1.2", mac="AA:00", friendly_name="PC <b>", essid=None),
                s("device_tracker.old", "not_home", ip="192.168.1.3", mac="y", friendly_name="Vieux"),
                s("device_tracker.tel", "home", ip="192.168.1.4", mac="z", friendly_name="Tel", essid="Maison"),
                s("device_tracker.gps", "home", friendly_name="Tel"),
                s("sensor.pc_rx", "0.5", **mb), s("sensor.pc_tx", "2", **mb),
                s("sensor.gw_cpu_utilization", "21.4"), s("sensor.gw_state", "connected"), s("sensor.gw_google_wan_latency", "9"),
                s("sensor.ap1_clients", "7"), s("sensor.ap1_state", "Connected", friendly_name="Borne State"), s("sensor.ap1_cpu_utilization", "3")]

    def test_same_shape_as_the_gateway(self):
        st = self.states(); ha = HomeAssistant("http://x", "t", fetch=lambda p: st); ha.poll()
        c = {x["ip"]: x for x in ha.net["clients"]}
        self.assertEqual((c["192.168.1.2"]["name"], c["192.168.1.2"]["id"], c["192.168.1.2"]["down"], c["192.168.1.2"]["upl"]), ("PC <b>", "aa:00", 16.0, 4.0))
        self.assertEqual((c["192.168.1.4"]["ssid"], c["192.168.1.4"]["wired"]), ("Maison", False)); self.assertNotIn("192.168.1.3", c)
        self.assertEqual(ha.names["192.168.1.3"], "Vieux")

    def test_gateway_and_access_points_are_found_alone(self):
        st = self.states(); ha = HomeAssistant("http://x", "t", fetch=lambda p: st); ha.poll()
        self.assertEqual((ha.net["gateway"]["cpu"], ha.net["gateway"]["lat"]), (21.4, 9.0))
        self.assertEqual([(a["name"], a["n"], a["up"]) for a in ha.net["aps"]], [("Borne", 7, True)])


class SyslogTest(unittest.TestCase):
    RAW = b'<45>Dec 26 01:48:32 GW GW [LAN_WAN-A-1] DESCR="R" IN=br0 OUT=eth6 SRC=192.168.1.2 DST=203.0.113.1 PROTO=TCP SPT=5 DPT=443'

    def test_sender_queue_and_unknown(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            st = Store(os.path.join(d, "s.db")); sy = Syslog(st, Domains(st), Geo(None), {"192.168.1.254"}, queue_max=3)
            sy.receive(self.RAW, "192.168.1.66"); self.assertEqual((sy.rejected, sy.rejected_from), (1, "192.168.1.66"))
            for _ in range(5): sy.receive(self.RAW, "192.168.1.254")
            self.assertEqual((sy.received, sy.dropped), (5, 2))
            sy.receive(b"\xff\xfe", "192.168.1.254"); sy.drain(); self.assertEqual(st.snapshot(9)[1][0]["n"], 3)
            sy.receive(b"\xff\xfe", "192.168.1.254"); sy.drain(); self.assertEqual(sy.unknown, 1); st.close()

    def test_wrong_gateway_clock_uses_reception_time(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            st = Store(os.path.join(d, "s.db")); sy = Syslog(st, Domains(st), Geo(None), {"192.168.1.254"})
            sy._one(time.time(), self.RAW.replace(b"Dec 26", b"Jun 03")); r = st.snapshot(9)[1][0]; st.close()
            self.assertLess(abs(r["t"] / 1000 - time.time()), 5); self.assertTrue(sy.skew)


class GeoTest(unittest.TestCase):
    def test_lookup(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "g.csv")
            with open(p, "w") as f: f.write("1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\nbad\n2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,FR\n")
            g = Geo(p)
            self.assertEqual([g.get(x) for x in ("1.0.0.7", "1.0.1.0", "8.8.8.8", "2001:db8::1", "192.168.1.1", "0.0.0.1")], ["AU", "", "US", "FR", "", ""])
            self.assertTrue(g.active); self.assertFalse(Geo(p + "x").active)

    def test_lan(self):
        self.assertEqual([is_lan(x) for x in ("192.168.1.2", "10.0.0.1", "8.8.8.8", "fe80::1", "", "x")], [True, True, False, True, False, False])


if __name__ == "__main__":
    unittest.main()
