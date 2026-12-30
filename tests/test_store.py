import os, sqlite3, tempfile, threading, unittest
from app.store import Store


def ev(t, **k):
    e = dict(t=int(t * 1000), r=int(t * 1000), k="fw", s="out", b=0, src="192.168.1.2", sp=5, dst="203.0.113.1", p=443,
             pr="TCP", rule="R", z="LAN vers WAN", redir=0)
    e.update(k)
    return e


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = os.path.join(self.dir.name, "n.db")
        self.now = 1_800_000_000.0
        self.st = self.new()

    def new(self, **k):
        return Store(self.path, clock=lambda: self.now, **k)

    def tearDown(self):
        self.st.close()
        self.dir.cleanup()


class Group(Base):
    def test_same_line_within_two_seconds_is_grouped(self):
        a = self.st.add(ev(self.now)); self.now += 1.5
        b = self.st.add(ev(self.now, sp=6))
        self.assertIs(a, b); self.assertEqual(a["n"], 2)
        self.now += 2.5
        self.assertIsNot(self.st.add(ev(self.now)), a)

    def test_insistent_connection_gets_a_fresh_line_every_five_seconds(self):
        ids = []
        for _ in range(12):
            ids.append(self.st.add(ev(self.now))["i"]); self.now += 1
        self.assertEqual([ids.count(i) for i in dict.fromkeys(ids)], [6, 6])

    def test_other_verdict_not_grouped(self):
        self.assertIsNot(self.st.add(ev(self.now)), self.st.add(ev(self.now, b=1)))

    def test_bins_count_repetitions(self):
        for _ in range(7): self.st.add(ev(self.now))
        self.st.add(ev(self.now, b=1, s="in"))
        self.assertEqual(self.st.bins(), {str(int(self.now // 5)): {"out": [7, 0], "in": [0, 1]}})

    def test_bins_cover_fifteen_minutes(self):
        self.st.add(ev(self.now)); self.now += 890
        self.assertEqual(len(self.st.bins()), 1)
        self.now += 60
        self.assertEqual(self.st.bins(), {})


class Stream(Base):
    def test_resume_has_no_gap_and_no_duplicate(self):
        for i in range(5): self.st.add(ev(self.now, p=i + 1))
        v, l = self.st.since(0)
        self.assertIsNone(l)                        # position inconnue : il faut un instantané
        v, l = self.st.snapshot(100); self.assertEqual(len(l), 5)
        self.assertEqual(self.st.since(v), (v, []))
        self.st.add(ev(self.now, p=1)); self.st.add(ev(self.now, p=9))
        v2, l = self.st.since(v)
        self.assertEqual([(e["p"], e["n"]) for e in l], [(1, 2), (9, 1)])
        self.assertIsNone(self.st.since(v2 + 1)[1])

    def test_position_too_old_asks_snapshot(self):
        st = self.st; v, _ = st.snapshot(1)
        st.log_max = 10
        for i in range(30): st.add(ev(self.now, p=i + 1))
        self.assertIsNone(st.since(v)[1])

    def test_late_domain(self):
        e = self.st.add(ev(self.now)); v, _ = self.st.snapshot(5)
        self.st.name_domain("192.168.1.2", "203.0.113.1", "a.example")
        self.assertEqual(self.st.since(v)[1][0]["dom"], "a.example")
        self.now += 60; f = self.st.add(ev(self.now)); self.now += 20
        self.st.name_domain("192.168.1.2", "203.0.113.1", "b.example")
        self.assertNotEqual(f.get("dom"), "b.example")


class Disk(Base):
    def test_restart_keeps_events_and_ids_grow(self):
        a = self.st.add(ev(self.now)); self.st.add(ev(self.now)); v, _ = self.st.snapshot(9); self.st.close()
        self.now += 1; self.st = self.new()
        v2, l = self.st.snapshot(9)
        self.assertEqual([(e["i"], e["n"]) for e in l], [(a["i"], 2)])
        self.assertGreater(v2, v)
        self.assertGreater(self.st.add(ev(self.now, p=1))["i"], a["i"])

    def test_event_written_once_after_grouping_ends(self):
        self.st.add(ev(self.now)); self.st.flush()
        self.assertEqual(self.st.search("")["total"], 0)
        self.now += 1; self.st.add(ev(self.now)); self.now += 4; self.st.flush(); self.st.flush()
        r = self.st.search(""); self.assertEqual((r["total"], r["rows"][0]["n"]), (1, 2))

    def test_purge_age_size_and_hours(self):
        for i in range(3000): self.st.add(ev(self.now, p=i % 60000 + 1, rule="x" * 100))
        self.st.flush(True); self.now += 90000
        self.st.add(ev(self.now)); self.st.flush(True); self.st.purge()
        self.assertEqual(self.st.search("")["total"], 1)
        self.assertEqual([h["a"] for h in self.st.hours()], [3000, 1])
        for i in range(3000): self.st.add(ev(self.now + i / 1000, p=i + 1, rule="x" * 100))
        self.st.flush(True); self.st.max_bytes = 300_000; self.st.purge()
        c = sqlite3.connect(self.path); u = c.execute("select count(*),min(p) from ev where p<>443").fetchone(); c.close()
        self.assertTrue(0 < u[0] < 3000); self.assertGreater(u[1], 1)
        self.assertLessEqual(self.st.used(), 300_000)

    def test_search_is_literal_and_filters(self):
        self.st.add(ev(self.now, dom="cdn.example", p=1)); self.st.add(ev(self.now, b=1, src="192.168.1.9", rule="100%' OR 1=1", p=2))
        self.st.flush(True); s = self.st.search
        self.assertEqual(s("cdn")["total"], 1); self.assertEqual(s("%")["total"], 1); self.assertEqual(s("' OR 1=1")["total"], 1)
        self.assertEqual(s("", b=1)["total"], 1); self.assertEqual(s("", dev="192.168.1.9")["total"], 1)
        self.assertEqual(s("salon", ips=["192.168.1.9"])["total"], 1)

    def test_search_firewall_means_everything_but_dns(self):
        self.st.add(ev(self.now, s="in", p=1)); self.st.add(ev(self.now, s="lan", p=2)); self.st.add(ev(self.now, k="dns", s="dns", p=53)); self.st.flush(True)
        self.assertEqual([self.st.search("", s=x)["total"] for x in ("fw", "dns", "in", "")], [2, 1, 1, 3])

    def test_search_by_country(self):
        self.st.add(ev(self.now, cc="US", p=1)); self.st.add(ev(self.now, cc="FR", p=2)); self.st.flush(True)
        self.assertEqual(self.st.search("pays:us")["total"], 1); self.assertEqual(self.st.search("pays:DE")["total"], 0)

    def test_opened_and_local_only(self):
        self.st.add(ev(self.now, s="in", redir=1, src="1.2.3.4", rule="Web proxy")); self.st.add(ev(self.now, s="lan", redir=1, rule="Web proxy"))
        self.st.add(ev(self.now, b=1, src="192.168.1.60")); self.st.flush(True)
        self.assertEqual([(o["rule"], o["p"], o["n"], o["ips"]) for o in self.st.opened()], [("Web proxy", 443, 1, 1)])
        self.assertEqual(self.st.outgoing(["192.168.1.60"]), [{"ip": "192.168.1.60", "b": 1, "n": 1, "t": int(self.now * 1000)}])

    def test_disk_failure_is_reported_and_memory_bounded(self):
        self.st.db.close(); self.st.pending_max = 50
        for i in range(80): self.st.add(ev(self.now, p=i + 1))
        self.st.flush(True)
        self.assertTrue(self.st.error); self.assertEqual(len(self.st.pending), 50); self.assertEqual(self.st.unsaved, 30)
        self.assertEqual(len(self.st.snapshot(100)[1]), 80)


class Aggregates(Base):
    def top(self, **k): return self.st.panels(**k)

    def test_panels_follow_events_and_forget_old_minutes(self):
        self.st.add(ev(self.now)); self.st.add(ev(self.now, b=1, s="in", rule="X", cc="FR", src="203.0.113.8"))
        self.st.add(ev(self.now, k="dns", s="dns", b=1, dom="ad.example", dst="", ms=4.0))
        p = self.top()
        self.assertIn(["203.0.113.1", 1, 0], p["dst"]); self.assertEqual(p["att"], [["203.0.113.8", 0, 1]]); self.assertIn(["X", 0, 1], p["why"])
        self.assertEqual(p["geo"], [["FR", 0, 1]]); self.assertEqual(p["ads"], [["ad.example", 0, 1]]); self.assertEqual(p["dns"]["ms"], 4.0)
        self.now += 16 * 60
        self.assertEqual((self.top()["dst"], self.top()["dns"]["b"]), ([], 0))

    def test_late_domain_moves_the_count(self):
        self.st.add(ev(self.now)); self.st.name_domain("192.168.1.2", "203.0.113.1", "a.example")
        self.assertEqual(self.top()["dst"], [["a.example", 1, 0]])

    def test_exposed_groups_the_risky_connections_that_got_through(self):
        s, t = self.st, self.now
        for k in ({"p": 23, "pr": "TCP"}, {"p": 23, "pr": "TCP", "sp": 9}, {"p": 443, "pr": "TCP"}, {"p": 23, "pr": "TCP", "b": 1}):
            s.add(ev(t, **k))
        s.flush(True)
        self.assertEqual([(r["src"], r["p"], r["x"], r["n"]) for r in s.exposed()], [("192.168.1.2", 23, "3clear", 2)])

    def test_hidden_devices_leave_the_tops(self):
        self.st.add(ev(self.now)); self.st.add(ev(self.now, src="192.168.1.9", dst="203.0.113.7"))
        self.assertEqual(self.top(hide={"192.168.1.9"})["dst"], [["203.0.113.1", 1, 0]])


class Upgrade(Base):
    def test_old_database_gains_the_new_column(self):
        self.st.add(ev(self.now)); self.st.close()
        c = sqlite3.connect(self.path); c.execute("alter table ev drop column w"); c.commit(); c.close()
        self.st = self.new(); self.st.add(ev(self.now, w="eth1", dst="203.0.113.4")); self.st.flush(True)
        self.assertEqual(self.st.search("")["total"], 2); self.assertEqual(self.st.search("", wan=["eth1"])["total"], 1)


class More(Base):
    def test_search_hides_devices_and_treats_wildcards_as_text(self):
        self.st.add(ev(self.now, dom="a_b.example")); self.st.add(ev(self.now, src="192.168.1.9", dom="axb.example")); self.st.flush(True)
        self.assertEqual(self.st.search("a_b")["total"], 1); self.assertEqual(self.st.search("%")["total"], 0)
        self.assertEqual(self.st.search("", hide=["192.168.1.9"])["total"], 1)

    def test_retention_is_configurable(self):
        self.st.keep = 3 * 86400; self.st.add(ev(self.now)); self.st.flush(True); self.now += 2 * 86400
        self.st.purge(); self.assertEqual(self.st.search("")["total"], 1)

    def test_measures_are_averaged_and_purged(self):
        self.st.measure({"rx:WAN": 10, "x": None}); self.now += 60; self.st.measure({"rx:WAN": 30})
        self.assertEqual([p[1] for p in self.st.series("rx:WAN", 3600, 10)["points"]], [20.0])
        self.now += 40 * 86400; self.st.purge(); self.assertEqual(self.st.series("rx:WAN", 90 * 86400, 10)["points"], [])

    def test_wifi_measures_are_kept_two_weeks(self):
        self.st.measure({"rx:WAN": 10, "apu:aa:01:5": 40, "apn:aa:01": 3}); self.now += 15 * 86400; self.st.flush(True); self.st.purge()
        left = lambda k: len(self.st.series(k, 30 * 86400, 10)["points"])
        self.assertEqual((left("rx:WAN"), left("apu:aa:01:5"), left("apn:aa:01")), (1, 0, 0))

    def test_alert_history(self):
        i = self.st.alert_open("wan_down", "bad", "WAN", {"name": "A"}); self.now += 5; self.st.alert_close(i)
        a = self.st.alerts()[0]; self.assertEqual((a["kind"], a["data"], a["end"] - a["t"]), ("wan_down", {"name": "A"}, 5000))

    def test_reading_does_not_wait_for_a_writer(self):
        self.st.add(ev(self.now)); self.st.flush(True)
        with self.st.dblock: self.assertEqual(self.st.search("")["total"], 1)

    def test_known_devices(self):
        self.assertEqual(self.st.first_seen(["a", "b"]), []); self.assertEqual(self.st.first_seen(["a", "c"]), ["c"])

    def test_device_sheet(self):
        now = self.now
        self.st.add(ev(now, dom="a.example")); self.st.add(ev(now, b=1, dom="b.example", p=80)); self.st.add(ev(now, src="192.168.1.99")); self.st.flush(True)
        d = self.st.device(["192.168.1.2"])
        self.assertEqual({x[0]: x[1:] for x in d["dst"]}, {"a.example": [1, 0], "b.example": [0, 1]})
        self.assertEqual({x[0] for x in d["port"]}, {"443/TCP", "80/TCP"}); self.assertEqual(sum(x[1] + x[2] for x in d["hours"]), 2)

    def test_device_sheet_ranks_blocked_destinations_by_count(self):
        for k, (name, n) in enumerate((("few.example", 1), ("many.example", 5), ("some.example", 3))):
            for i in range(n):
                self.st.add(ev(self.now - i * 60, b=1, dom=name, dst=f"203.0.113.{k + 10}"))
        self.st.flush(True)
        self.assertEqual([x[0] for x in self.st.device(["192.168.1.2"])["dst"]], ["many.example", "some.example", "few.example"])


class World(Base):
    def test_countries_both_ways_without_hidden_devices(self):
        for k in (dict(cc="US"), dict(cc="US", b=1, src="192.168.1.9"), dict(s="in", b=1, src="203.0.113.7", dst="192.168.1.2", cc="CN"), dict(cc="")):
            self.st.add(ev(self.now, **k))
        self.assertEqual(sorted(self.st.panels()["world"]), [["CN", 0, 1, 0, 0], ["US", 0, 0, 1, 1]])
        self.assertEqual(sorted(self.st.panels(hide=["192.168.1.9"])["world"]), [["CN", 0, 1, 0, 0], ["US", 0, 0, 1, 0]])
        self.now += 3600; self.assertEqual(self.st.panels()["world"], [])

    def test_a_port_forward_trace_is_never_an_accepted_country(self):
        """La passerelle écrit cette ligne avant de décider : elle ne prouve pas que la connexion est entrée."""
        t = dict(s="in", redir=1, dst="192.168.1.2")
        for cc, src in (("US", "203.0.113.7"), ("FR", "203.0.113.8")):
            self.st.add(ev(self.now, cc=cc, src=src, **t))
        self.st.add(ev(self.now, cc="FR", src="203.0.113.9", b=1, **t)); self.st.flush(True)
        p = self.st.panels()
        self.assertEqual((p["world"], p["geo"], p["att"]), ([["FR", 0, 1, 0, 0]], [["FR", 0, 1]], [["203.0.113.9", 0, 1]]))
        self.assertEqual([x[:3] for x in self.st.tops("c", 3600)], [["iFR", 0, 1]])
        # pays acceptés connus : ceux-là sont montrés comme reçus, les autres jamais
        only = {"allow": True, "countries": ["FR", "BE"]}
        self.assertEqual(self.st.panels(limit=only)["world"], [["FR", 1, 1, 0, 0]])
        self.assertCountEqual(self.st.panels(limit={"allow": False, "countries": ["FR"]})["world"], [["FR", 0, 1, 0, 0], ["US", 1, 0, 0, 0]])
        self.assertEqual(self.st.panels(hide=["192.168.1.2"], limit=only)["world"], [])
        d = self.st.country("US", 3600); self.assertEqual((d["in"], d["seen"], d["src"]), ([0, 0], 1, []))
        d = self.st.country("FR", 3600); self.assertEqual((d["in"], d["seen"]), ([0, 1], 1))

    def test_inbound_keeps_redirections_apart(self):
        k = dict(s="in", src="198.51.100.7", p=22)
        self.st.add(ev(self.now, redir=1, dst="203.0.113.9", **k)); self.st.add(ev(self.now, redir=0, dst="192.168.1.2", **k)); self.st.flush(True)
        self.assertEqual({x["dst"]: x["redir"] for x in self.st.inbound(50)}, {"203.0.113.9": 1, "192.168.1.2": 0})

    def test_inbound_details(self):
        a = dict(s="in", src="203.0.113.7", dst="192.168.1.2", p=22, rule="Bloquer", b=1, cc="CN")
        for t in (-7200, -60, -30): self.st.add(ev(self.now + t, **a))
        self.st.add(ev(self.now - 90000, **{**a, "p": 23})); self.st.add(ev(self.now - 5)); self.st.flush(True)
        r = self.st.inbound(50); self.assertEqual(len(r), 1)
        self.assertEqual(r[0], {"src": "203.0.113.7", "cc": "CN", "p": 22, "pr": "TCP", "dst": "192.168.1.2", "rule": "Bloquer", "b": 1, "redir": 0, "n": 3,
                                "t0": int((self.now - 7200) * 1000), "t": int((self.now - 30) * 1000)})

    def test_daily_volume_from_minute_averages(self):
        for i in range(3):
            self.st.measure({"down:WAN": 80.0, "up:WAN": 8.0, "cpu": 50}); self.now += 60
        self.st.flush(True); v = self.st.volume(7)
        self.assertEqual(sum(r[1] for r in v), 1800); self.assertEqual(sum(r[2] for r in v), 180); self.assertRegex(v[0][0], r"^\d{4}-\d\d-\d\d$")


class Lot7(Base):
    def test_risk_is_stored_and_searchable(self):
        self.st.add(ev(self.now, s="in", p=22)); self.st.add(ev(self.now, p=21)); self.st.add(ev(self.now)); self.st.flush(True)
        self.assertEqual([r["x"] for r in self.st.search("", risk="3")["rows"]], ["3admin"])
        self.assertEqual(self.st.search("", risk="2")["total"], 1)
        self.assertEqual(self.st.search("", risk="23")["total"], 2)

    def test_rows_from_before_have_no_level(self):
        self.st.add(ev(self.now)); self.st.close()
        c = sqlite3.connect(self.path); c.execute("alter table ev drop column x"); c.commit(); c.close()
        self.st = self.new()
        self.assertNotIn("x", self.st.search("")["rows"][0]); self.assertEqual(self.st.search("", risk="1")["total"], 0)

    def test_column_filters_combine(self):
        self.st.add(ev(self.now, src="192.168.1.2", dom="a.example")); self.st.add(ev(self.now, src="192.168.1.3", dom="a.example", rule="Autre"))
        self.st.add(ev(self.now, src="192.168.1.2", dst="203.0.113.9")); self.st.flush(True)
        n = lambda **k: self.st.search("", **k)["total"]
        self.assertEqual(n(src="1.2"), 2); self.assertEqual(n(src="1.2", dst="a.ex"), 1)
        self.assertEqual(n(rule="autre"), 1); self.assertEqual(n(src="%"), 0)
        self.assertEqual(n(src="nom", srcips=["192.168.1.3"]), 1)

    def test_destinations_over_a_period(self):
        for d in ("a.example", "a.example", "b.example"): self.st.add(ev(self.now, dom=d))
        self.st.add(ev(self.now, dst="203.0.113.7", b=1)); self.st.add(ev(self.now, s="in")); self.st.add(ev(self.now, k="dns", s="dns", dom="c.example"))
        self.st.flush(True)
        self.assertCountEqual(self.st.tops("d", 3600), [["a.example", 2, 0, 1], ["b.example", 1, 0, 1], ["203.0.113.7", 0, 1, 1]])

    def test_destination_named_after_the_fact_moves(self):
        self.st.add(ev(self.now)); self.st.name_domain("192.168.1.2", "203.0.113.1", "late.example")
        self.assertEqual(self.st.tops("d", 3600), [["late.example", 1, 0, 1]])

    def test_start_of_the_counts(self):
        self.assertIsNone(self.st.roll_since())
        self.st.add(ev(self.now, dom="a.example")); h = int(self.now // 3600) * 3600000
        self.assertEqual(self.st.roll_since(), h); self.st.flush(True); self.now += 7200
        self.assertEqual(self.st.roll_since(), h)

    def test_country_detail(self):
        self.st.add(ev(self.now, cc="DE", dom="a.example")); self.st.add(ev(self.now, cc="DE", b=1, src="192.168.1.3"))
        self.st.add(ev(self.now, cc="DE", s="in", src="203.0.113.5", dst="192.168.1.2", b=1)); self.st.add(ev(self.now, cc="FR", dst="203.0.113.8")); self.st.flush(True)
        r = self.st.country("DE", 3600)
        self.assertEqual((r["out"], r["in"]), ([1, 1], [0, 1]))
        self.assertEqual({d[0]: d[1:] for d in r["devices"]}, {"192.168.1.2": [1, 1], "192.168.1.3": [0, 1]})
        self.assertIn(["a.example", 1, 0], r["dst"]); self.assertEqual(r["port"][0], ["443/TCP", 1, 2])
        self.assertEqual(self.st.country("DE", 3600, hide=["192.168.1.3"])["out"], [1, 0])
        self.assertEqual(self.st.country("ZZ", 3600)["devices"], [])


class Audit(Base):
    def test_last_check_of_each_device(self):
        self.st.check_put("a", {"ports": {"80": [1, 2]}}); self.st.check_put("a", {"ports": {}}); self.st.check_put("b", {"up": True})
        self.st.close(); self.st = self.new()
        self.assertEqual(self.st.checks(), {"a": {"ports": {}, "t": int(self.now)}, "b": {"up": True, "t": int(self.now)}})

    def test_a_finding_opens_closes_and_counts_in_the_mean(self):
        a = self.now
        self.st.finding_sync([("telnet:a:23", "bad"), ("tls:b:443", "warn")]); self.assertIsNone(self.st.mean_fix(a - 1))
        self.now += 3600; self.st.finding_sync([("tls:b:443", "warn")])
        f = self.st.findings()
        self.assertEqual((f["telnet:a:23"]["closed"], f["tls:b:443"]["closed"]), (int(a + 3600), None))
        self.assertEqual(self.st.mean_fix(a - 1), 3600)
        self.now += 60; self.st.finding_sync([("telnet:a:23", "bad")])
        self.assertEqual((self.st.findings()["telnet:a:23"]["closed"], self.st.findings()["telnet:a:23"]["t"]), (None, int(self.now)))

    def test_an_accepted_finding_comes_back_when_it_gets_worse(self):
        self.st.finding_ok("cert::x", "warn", "remplacé demain")
        self.now += 60; self.st.finding_sync([("cert::x", "warn")])
        f = self.st.findings()["cert::x"]; self.assertEqual((f["why"], f["ok"]), ("remplacé demain", int(self.now - 60)))
        self.st.finding_sync([("cert::x", "bad")]); self.assertIsNone(self.st.findings()["cert::x"]["ok"])

    def test_acceptance_survives_an_absence_and_can_be_undone(self):
        self.st.finding_sync([("k", "warn")]); self.st.finding_ok("k", "warn", "voulu")
        self.st.finding_sync([]); self.assertIsNone(self.st.mean_fix(0))        # accepté : ce n'est pas une correction
        self.st.finding_sync([("k", "warn")]); self.assertEqual(self.st.findings()["k"]["why"], "voulu")
        self.assertTrue(self.st.finding_undo("k")); self.assertIsNone(self.st.findings()["k"]["ok"]); self.assertFalse(self.st.finding_undo("rien"))

    def test_old_ones_are_dropped_but_not_the_accepted(self):
        self.st.finding_sync([("a", "warn"), ("b", "warn")]); self.st.finding_ok("b", "warn", "voulu"); self.st.finding_sync([]); self.st.check_put("a", {})
        self.now += 200 * 86400; self.st.purge()
        self.assertEqual((list(self.st.findings()), self.st.checks()), (["b"], {}))


class Closing(unittest.TestCase):
    def test_closing_waits_for_the_work_in_progress(self):
        """Fermer la base pendant qu'un autre fil s'en sert fait planter Python lui-même."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            s = Store(os.path.join(d, "x.db"))
            with s.dblock:
                t = threading.Thread(target=s.close); t.start(); t.join(.3)
                self.assertEqual(s.db.execute("select 1").fetchone(), (1,))
            t.join(5); self.assertFalse(t.is_alive())
            self.assertRaises(sqlite3.ProgrammingError, s.db.execute, "select 1")
            s.purge()       # le fil d'écriture peut encore passer une fois : sans effet, sans erreur


if __name__ == "__main__":
    unittest.main()
