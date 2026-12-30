import json
import tempfile
import time
import unittest

from app.dnstime import DnsTimes, kind, reach, server
from app.net import HttpError
from tests import test_server as base
from tests import test_sources as src

NOW = 1_800_000_000


def entry(ms="0.2", cached=False, up="https://dns.example:443/private-id", **k):
    return src.item("x", elapsedMs=ms, cached=cached, upstream=up, **k)


class Kinds(unittest.TestCase):
    def test_who_answered(self):
        self.assertEqual(kind(entry(cached=True)), "cache")
        self.assertEqual(kind(entry()), "up")
        self.assertEqual(kind(entry(reason="FilteredBlackList")), "block")
        self.assertEqual(kind(entry(up="")), "own")
        self.assertEqual(kind(entry(reason="Rewrite", up="")), "own")
        self.assertEqual(kind(entry(reason="FilteredSafeSearch")), "up")
        self.assertEqual(kind(src.item("x")), "any")        # version d'AdGuard qui ne dit pas d'où vient la réponse

    def test_server_name_without_its_private_part(self):
        self.assertEqual(server("https://dns.example:443/private-id"), "https://dns.example:443")
        self.assertEqual(server("tls://user:pw@dns.example"), "tls://dns.example")
        self.assertEqual(server("192.0.2.1:53"), "192.0.2.1:53")
        self.assertEqual(server("[/lan/]192.0.2.1"), "192.0.2.1")
        self.assertEqual(server(None), "")


class Times(unittest.TestCase):
    def setUp(self):
        self.d = DnsTimes(clock=lambda: NOW)

    def add(self, ms, t=NOW - 60, client="192.168.1.2", **k):
        self.d.add(t, entry(str(ms), client=client, **k))

    def test_mean_is_the_sum_over_the_count_and_each_kind_shows_its_part(self):
        for _ in range(9): self.add(0.2, cached=True)
        self.add(98.2)
        r = self.d.report()
        self.assertEqual((r["n"], r["ms"], r["med"], r["max"]), (10, 10.0, .2, 98.2))
        self.assertEqual(r["kinds"], {"cache": [9, 1.8], "up": [1, 98.2]})
        self.assertEqual(r["ups"], [["https://dns.example:443", 1, 98.2, 98.2]])
        self.assertEqual(sum(n for _, n in r["hist"]), 10)
        self.assertEqual((r["slow"][0]["ms"], r["slow"][0]["up"], r["slow"][0]["kind"]), (98.2, "https://dns.example:443", "up"))

    def test_same_fifteen_minutes_as_the_map(self):
        self.add(5, t=NOW - 16 * 60); self.add(1, t=NOW - 14 * 60)
        r = self.d.report()
        self.assertEqual((r["n"], r["ms"], r["min"]), (1, 1.0, 15))

    def test_hidden_devices_are_left_out_like_on_the_map(self):
        self.add(1); self.add(100, client="192.168.1.9")
        self.assertEqual(self.d.report({"192.168.1.9"})["ms"], 1.0)

    def test_nothing_yet(self):
        r = self.d.report()
        self.assertEqual((r["n"], r["ms"], r["med"], r["slow"]), (0, None, None, []))

    def test_unreadable_time_is_not_counted_as_zero(self):
        self.add("abc"); self.add("nan"); self.add("-3"); self.d.add(NOW, {"client": "x"})
        self.assertEqual(self.d.report()["n"], 0)

    def test_a_flood_stays_bounded(self):
        for _ in range(30000): self.add(1)
        self.assertLessEqual(self.d.report()["n"], 20000)


class Around(unittest.TestCase):
    def test_reach_is_the_best_of_three(self):
        t = iter([0, .009, 1, 1.001, 2, 2.004])
        class Sock:
            def close(self): pass
        seen = []
        self.assertEqual(reach("http://192.0.2.5:3000", lambda a, timeout: seen.append(a[:2]) or Sock(), lambda: next(t)), 1.0)
        self.assertEqual(seen, [("192.0.2.5", 3000)] * 3)

    def test_unreachable(self):
        def no(a, timeout): raise OSError
        self.assertIsNone(reach("http://192.0.2.5", no))
        self.assertIsNone(reach("http://192.0.2.5:notaport", no))


class Source(src.AdGuardTest):
    def test_poll_feeds_the_times_even_for_queries_already_stored(self):
        self.ag.start = self.now
        self.log = [src.item(src.iso(self.now - 5), cached=True)]; self.ag.poll(); self.ag.poll()
        self.assertEqual(self.rows(), [])
        self.assertEqual((self.ag.times.report()["n"], self.ag.times.report()["ms"]), (1, 12.5))

    def test_missing_time_never_counts_as_zero_on_the_map(self):
        self.log = [src.item(src.iso(self.now - 5), "a.example"), src.item(src.iso(self.now - 6), "b.example", elapsedMs=""), src.item(src.iso(self.now - 7), "c.example", elapsedMs="nan")]
        self.ag.poll()
        self.assertEqual(self.st.panels()["dns"]["ms"], 12.5)

    def test_adguard_settings_are_read_once_in_a_while(self):
        calls = []
        def fetch(p):
            calls.append(p)
            return {"/control/stats": {"avg_processing_time": .0102, "time_units": "hours", "dns_queries": [0] * 24},
                    "/control/dns_info": {"cache_enabled": True, "cache_size": 4194304, "upstream_mode": "parallel", "cache_optimistic": False}}[p]
        self.ag.fetch = fetch
        a = self.ag.about()
        self.assertEqual(a, {"avg": 10.2, "hours": 24, "cache": True, "size": 4194304, "mode": "parallel", "optimistic": False})
        self.ag.about(); self.assertEqual(len(calls), 2)

    def test_old_or_refused_adguard_still_answers(self):
        def fetch(p):
            if p == "/control/stats": raise HttpError(403)
            return {"cache_size": 0, "upstream_mode": ""}
        self.ag.fetch = fetch
        self.assertEqual(self.ag.about(), {"avg": None, "hours": None, "cache": False, "size": 0, "mode": "load_balance", "optimistic": None})


class Route(base.Web):
    def js(self, *a):
        r, _ = self.req("POST", "/api/login", {"password": base.PW})
        return super().js(*a, Cookie=r.getheader("Set-Cookie").split(";")[0])

    def test_without_adguard(self):
        self.app.run.pop("adguard", None)
        self.assertEqual(self.js("GET", "/api/dns")[1], {"on": False})

    def test_full_answer(self):
        d = DnsTimes(); d.add(time.time(), entry("4.2"))
        s = type("S", (), {"times": d, "about": lambda s: {"cache": True}})()
        self.app.run["adguard"] = ("", s, type("E", (), {"set": lambda s: None})())
        r = self.js("GET", "/api/dns")[1]
        self.assertEqual((r["on"], r["n"], r["ms"], r["about"]), (True, 1, 4.2, {"cache": True}))
        self.assertIn("reach", r); self.assertNotIn("private-id", json.dumps(r))


if __name__ == "__main__":
    unittest.main()
