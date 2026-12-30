import json
import os
import sqlite3
import tempfile
import unittest

from app.diary import KEEP, Diary
from app.sources import Syslog
from tests import test_server as base


def text(path):
    with open(path, encoding="utf8") as f: return f.read()


class Ring(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        self.path, self.t = os.path.join(self.dir.name, "diary.json"), 1000.
        self.d = self.make()

    def text(self): return text(self.path)

    def make(self): return Diary(self.path, lambda: self.t)

    def test_newest_first_and_kept_across_restarts(self):
        self.d.add("system", "info", "start", {"v": "1"}); self.t += 5
        self.d.add("source", "bad", "down", {"name": "NAS", "err": "timeout"})
        for d in (self.d, self.make()):
            self.assertEqual([(r["at"], r["src"], r["lvl"], r["kind"], r["n"]) for r in d.list()], [(1005000, "source", "bad", "down", 1), (1000000, "system", "info", "start", 1)])
            self.assertEqual(d.list()[0]["d"], {"name": "NAS", "err": "timeout"})

    def test_a_repeated_event_is_counted_not_piled_up(self):
        for _ in range(4):
            self.d.add("access", "warn", "refused", {"ip": "192.0.2.9"}); self.t += 60
        self.d.add("access", "warn", "refused", {"ip": "192.0.2.8"})
        self.assertEqual([(r["d"]["ip"], r["n"], r["at"]) for r in self.d.list()], [("192.0.2.8", 1, 1240000), ("192.0.2.9", 4, 1180000)])
        self.assertEqual(self.d.list()[1]["first"], 1000000)
        self.t += 3600
        self.d.add("access", "warn", "refused", {"ip": "192.0.2.9"})
        self.assertEqual([r["n"] for r in self.d.list()], [1, 1, 4])

    def test_a_flood_does_not_rewrite_the_file_each_time(self):
        self.d.add("access", "warn", "refused", {"ip": "192.0.2.9"})
        was = self.text()
        for _ in range(50): self.d.add("access", "warn", "refused", {"ip": "192.0.2.9"})
        self.assertEqual(self.text(), was)
        self.d.save()
        self.assertEqual(self.make().list()[0]["n"], 51)

    def test_bounded(self):
        self.d.rows = [{"at": i, "first": i, "src": "system", "lvl": "info", "kind": "start", "d": {"i": i}, "n": 1} for i in range(KEEP)]
        self.d.add("system", "info", "start", {"i": -1})
        self.assertEqual(len(self.d.list(KEEP * 2)), KEEP)
        self.assertEqual(self.make().list(KEEP)[-1]["at"], 1)

    def test_a_damaged_file_starts_afresh(self):
        for bad in ("{", "3", '[1, {"at": "x"}, {"at": 5}]'):
            with open(self.path, "w") as f: f.write(bad)
            self.assertEqual(self.make().list(), [], bad)

    def test_a_full_disk_does_not_stop_the_tool(self):
        d = Diary(os.path.join(self.dir.name, "absent", "diary.json"), lambda: self.t)
        d.add("system", "info", "start", {})
        self.assertEqual(len(d.list()), 1)


class Lines(unittest.TestCase):
    def test_last_raw_lines_say_which_were_not_understood(self):
        class Any:
            def __getattr__(self, k): return lambda *a, **b: ""
        s = Syslog(Any(), Any(), Any())
        s._one(12.5, b"<13>quelque chose d'inconnu\n")
        s._one(13, ("x" * 5000).encode())
        l = s.lines()
        self.assertEqual([r["at"] for r in l], [13000, 12500])
        self.assertEqual((l[1]["text"], l[1]["tag"]), ("<13>quelque chose d'inconnu", "unknown"))
        self.assertLessEqual(len(l[0]["text"]), 600)
        for i in range(2000): s._one(i, b"x")
        self.assertLessEqual(len(s.lines()), 500)


class Events(base.Web):
    def kinds(self, src=None): return [(r["kind"], r["lvl"], r["d"]) for r in self.app.diary.list() if src in (None, r["src"])]

    def test_start_is_recorded(self):
        self.assertEqual(self.kinds("system")[-1][0], "start")

    def fake(self, name, err):
        class R: error = err
        class S: retry = R()
        self.app.run[name] = ("", S(), type("E", (), {"set": lambda s: None})())
        return S.retry

    def test_a_source_is_told_once_down_and_once_back(self):
        r = self.fake("adguard", None)
        self.app.noted(); self.assertEqual(self.kinds("source"), [])
        r.error = "timeout"
        self.app.noted(); self.app.noted()
        self.assertEqual(self.kinds("source"), [("down", "bad", {"name": "AdGuard Home", "err": "timeout"})])
        r.error = "auth"; self.app.noted()
        self.assertEqual(self.kinds("source")[0][2]["err"], "auth")
        r.error = None; self.app.noted(); self.app.noted()
        self.assertEqual([k[:2] for k in self.kinds("source")], [("up", "good"), ("down", "bad"), ("down", "bad")])

    def test_a_computer_switched_off_is_not_a_failure(self):
        self.fake("machines:pc", "timeout"); self.app.noted()
        self.assertEqual(self.kinds("source")[0][:2], ("down", "info"))

    def test_a_removed_source_is_forgotten(self):
        self.fake("adguard", "timeout"); self.app.noted(); del self.app.run["adguard"]; self.app.noted()
        self.assertEqual(len(self.kinds("source")), 1)

    def test_unauthorised_syslog_sender(self):
        self.app.syslog.receive(b"x", "192.0.2.77"); self.app.noted(); self.app.noted()
        self.assertEqual(self.kinds("gateway"), [("sender", "warn", {"ip": "192.0.2.77"})])

    def test_changed_settings_name_the_section_never_the_value(self):
        c = self.cookie()
        self.assertEqual(self.req("POST", "/api/settings", {"ha": {"enabled": False, "url": "http://192.0.2.5:8123", "token": "tres-secret"}, "lang": "auto"}, Cookie=c)[0].status, 200)
        self.assertEqual(self.kinds("settings"), [("changed", "info", {"what": ["ha"], "ip": "127.0.0.1"})])
        self.assertNotIn("tres-secret", text(self.app.diary.path))

    def test_display_preferences_are_not_worth_a_line(self):
        c = self.cookie()
        self.req("POST", "/api/settings", {"theme": "dark"}, Cookie=c)
        self.assertEqual(self.kinds("settings"), [])

    cookie = base.WithPassword.cookie

    def test_sign_ins(self):
        for _ in range(6): self.req("POST", "/api/login", {"password": "devine-moi"})
        self.assertEqual([(k, l) for k, l, _ in self.kinds("access")], [("locked", "bad"), ("refused", "warn")])
        self.assertEqual(self.kinds("access")[0][2], {"ip": "127.0.0.1"})
        self.assertNotIn("devine-moi", text(self.app.diary.path))

    def test_good_sign_in(self):
        self.cookie()
        self.assertEqual(self.kinds("access"), [("login", "info", {"ip": "127.0.0.1"})])

    def test_internal_error(self):
        def broken(): raise sqlite3.OperationalError("database is locked")
        def leaky(): raise ValueError("jeton=abc")
        self.app._guard(broken); self.app._guard(leaky)
        self.assertEqual([k for k in self.kinds("system") if k[0] == "error"],
                         [("error", "bad", {"where": "leaky", "what": "ValueError"}), ("error", "bad", {"where": "broken", "what": "OperationalError", "why": "database is locked"})])

    def test_one_timeline(self):
        c = self.cookie()
        self.app.deeds.add("127.0.0.1", "portainer", "restart", "web")
        self.app.deeds.add("127.0.0.1", "portainer", "stop", "web", why="timeout")
        s, r = self.js("GET", "/api/diary", Cookie=c)
        self.assertEqual(s, 200)
        at = [x["at"] for x in r["rows"]]
        self.assertEqual(at, sorted(at, reverse=True))
        self.assertEqual({(x["src"], x["kind"], x["lvl"]) for x in r["rows"]} & {("service", "deed", "info"), ("service", "deed", "bad"), ("access", "login", "info")},
                         {("service", "deed", "info"), ("service", "deed", "bad"), ("access", "login", "info")})
        self.assertNotIn("lines", r)

    def test_gateway_lines_on_request(self):
        c = self.cookie()
        self.app.syslog._one(5, b"bonjour")
        s, r = self.js("GET", "/api/diary?raw=1", Cookie=c)
        self.assertEqual((s, r["lines"][0]["text"]), (200, "bonjour"))
        self.assertEqual({"received", "unknown", "rejected", "dropped", "last"} - set(r["gateway"]), set())

    def test_password_needed(self):
        self.assertEqual(self.req("GET", "/api/diary")[0].status, 401)
        self.assertEqual(self.req("GET", "/api/diary?raw=1")[0].status, 401)


if __name__ == "__main__":
    unittest.main()
