import os
import time
import unittest
from unittest import mock

from app import alerts
from app.auditor import due
from app.config import Bad, Config
from app.modules import checks
from tests.test_server import Web

RES = {"open": [80], "login": [80], "secure": False, "old": {}, "expired": {}, "up": True, "fail": []}


class Due(unittest.TestCase):
    def at(self, h, m=0, d=15): return time.mktime((2026, 12, d, h, m, 0, 0, 0, -1))

    def test_once_a_night_at_the_chosen_hour(self):
        self.assertFalse(due(self.at(2, 59), self.at(3, 5, 14), 3))
        self.assertTrue(due(self.at(3), self.at(3, 5, 14), 3))
        self.assertFalse(due(self.at(4), self.at(3, 1), 3))

    def test_a_missed_night_is_caught_up_in_the_morning_only(self):
        self.assertTrue(due(self.at(8), 0, 3)); self.assertFalse(due(self.at(14), 0, 3))

    def test_midnight_is_crossed(self):
        self.assertTrue(due(self.at(1), self.at(23, 5, 13), 23)); self.assertFalse(due(self.at(1), self.at(23, 5, 14), 23))

    def test_several_times_a_day_from_the_chosen_hour(self):
        self.assertTrue(due(self.at(9), self.at(3, 1), 3, 6)); self.assertFalse(due(self.at(8, 59), self.at(3, 1), 3, 6))
        self.assertTrue(due(self.at(2), self.at(15, 1, 14), 3, 6)); self.assertFalse(due(self.at(2), self.at(21, 1, 14), 3, 6))
        self.assertTrue(due(self.at(15), self.at(3, 1), 3, 12))

    def test_once_a_week_and_a_missed_one_waits_for_the_next_night(self):
        self.assertFalse(due(self.at(3), self.at(3, 1, 9), 3, 168)); self.assertTrue(due(self.at(3), self.at(3, 1, 8), 3, 168))
        self.assertFalse(due(self.at(14), self.at(3, 1, 8), 3, 168)); self.assertTrue(due(self.at(4), self.at(3, 1, 2), 3, 168))


class Nightly(Web):
    A, B = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"

    def prepare(self, path): Config(path).set_open()

    def setUp(self):
        super().setUp()
        self.seen, self.traps = [], ([], "")
        self.app.auditor.checks.probe = lambda ip, pace=None: self.seen.append(ip) or dict(RES)
        self.app.auditor.upnp = lambda ip: None
        self.app.honeypots = lambda: self.traps
        c = lambda i, ip: {"id": i, "ip": ip, "name": "", "net": "Maison", "seen": 0, "oui": "", "brand": "", "model": "", "family": ""}
        self.clients = [c(self.A, "192.168.7.10"), c(self.B, "192.168.7.11"), c("aa:aa:aa:aa:aa:03", "10.9.9.9")]
        net, fresh = self.app.raw_net()
        self.app.raw_net = lambda: ({**net, "clients": [dict(x) for x in self.clients]}, True)

    def nets(self, **k):
        self.assertEqual(self.js("POST", "/api/settings", {"audit": {"nets": ["192.168.7.0/24"], **k}})[0], 200)

    def run_(self, b=None):
        st, r = self.js("POST", "/api/check", b or {})
        end = time.time() + 5
        while self.app.auditor.checks.on and time.time() < end: time.sleep(.02)
        return st, r

    def audit(self): return self.js("GET", "/api/audit")[1]

    def test_nothing_without_a_network(self):
        self.assertEqual(self.run_(), (409, {"error": "nonet"})); self.assertEqual(self.seen, [])
        k = self.audit()["kpi"]
        self.assertEqual([k[x] for x in ("fix", "checked", "ports", "dns")], [None] * 4)

    def test_only_present_devices_of_chosen_networks(self):
        self.nets()
        self.js("POST", "/api/settings", {"devices": {"192.168.7.12": {"name": "Eteint"}}})     # réglé, mais absent en ce moment
        self.assertEqual(self.run_()[0], 200)
        self.assertEqual(sorted(self.seen), ["192.168.7.10", "192.168.7.11"])
        r = self.audit()
        self.assertEqual({x["id"] for x in r["find"] if x["k"] == "web"}, {self.A, self.B})
        self.assertEqual((r["kpi"]["checked"], r["kpi"]["known"], r["kpi"]["ports"]), (2, 4, 0)); self.assertTrue(r["run"]["last"])

    def test_traps_and_excluded_devices_are_left_alone(self):
        self.nets(); self.traps = (["192.168.7.11"], "")
        self.js("POST", "/api/settings", {"devices": {self.A: {"nocheck": True}}})
        self.run_(); self.assertEqual(self.seen, [])
        self.assertEqual(self.run_({"id": self.A}), (409, {"error": "nocheck"}))
        self.assertEqual(self.run_({"id": self.B}), (409, {"error": "honeypot"}))
        self.assertEqual(self.run_({"id": "aa:aa:aa:aa:aa:03"}), (409, {"error": "outnet"}))
        self.assertEqual(self.run_({"id": "inconnu"})[0], 400); self.assertEqual(self.seen, [])

    def test_an_unreadable_trap_list_stops_everything_until_confirmed(self):
        self.nets(); self.traps = ([], "honeypot")
        self.assertEqual(self.run_(), (409, {"error": "honeypot_unknown"})); self.assertEqual(self.seen, [])
        self.assertEqual(self.run_({"force": True})[0], 200); self.assertEqual(len(self.seen), 2)

    def test_running_now_and_every_night_are_two_things(self):
        r = self.audit()["run"]
        self.assertEqual((r["on"], r["night"], r["hour"], r["nets"]), (False, True, 3, []))

    def test_one_device_then_compared(self):
        self.nets(); self.run_({"id": self.A}); self.assertEqual(self.seen, ["192.168.7.10"])
        self.assertIsNone(self.audit()["run"]["last"])
        self.app.auditor.checks.probe = lambda ip, pace=None: {**RES, "open": [22, 80]}
        self.run_({"id": self.A}); st, r = self.js("GET", "/api/check?id=" + self.A)
        self.assertEqual((st, r["check"]["open"], r["check"]["prev"]["open"]), (200, [22, 80], [80]))

    def test_a_gateway_that_opens_ports_on_request_is_reported(self):
        self.app.auditor.upnp = lambda ip: ip == "192.168.7.1"
        self.nets(); self.run_(); x = [x for x in self.audit()["find"] if x["k"] == "upnp"]
        self.assertEqual([x["ip"] for x in x], ["192.168.7.1"])
        self.app.auditor.upnp = lambda ip: False
        self.run_(); self.assertFalse([x for x in self.audit()["find"] if x["k"] == "upnp"])

    def test_accept_then_take_back(self):
        self.nets(); self.run_(); key = f"web:{self.A}:80"; before = self.audit()["kpi"]["open"]["warn"]
        self.assertEqual(self.js("POST", "/api/finding", {"key": key, "why": "voulu"})[0], 200)
        r = self.audit(); x = next(x for x in r["find"] if x["key"] == key)
        self.assertEqual(x["ok"]["why"], "voulu"); self.assertEqual(r["kpi"]["open"]["warn"], before - 1)
        self.js("POST", "/api/finding", {"key": key, "undo": True})
        self.assertNotIn("ok", next(x for x in self.audit()["find"] if x["key"] == key))
        for b in ({"key": key}, {"key": key, "why": " "}, {"key": key, "why": "x" * 201}, {"key": "web:rien:1", "why": "a"}, {"key": 3, "why": "a"}, {"key": "nolog::", "why": "a"}):
            self.assertEqual(self.js("POST", "/api/finding", b)[0], 400, b)

    def test_after_a_restart_the_firewall_is_waited_for(self):
        ks = lambda: {x["k"] for x in self.audit()["find"]}
        self.assertIn("wait", ks()); self.assertNotIn("nolog", ks()); self.assertIsNone(self.audit()["score"])
        self.app.t0 -= 601; self.assertIn("nolog", ks())

    def test_follow_up_waits_for_a_complete_picture(self):
        self.nets(); self.run_(); self.app.auditor.track(); self.assertEqual(self.app.store.findings(), {})
        self.app.t0 -= 601; self.app.auditor.track(); got = self.app.store.findings()
        self.assertIn(f"web:{self.A}:80", got); self.assertFalse([k for k in got if k.startswith(("nolog", "wait", "threat", "mix"))])

    def test_only_new_findings_are_told(self):
        said = []; self.app.alerts.notify = lambda *x: said.append(x); self.app.t0 -= 601; a, st = self.app.auditor, self.app.store
        find = [{"k": "telnet", "sev": "bad", "key": "telnet:1", "name": "A"}]; self.app.audit = lambda: {"find": find, "score": 50}
        a.track(); self.assertEqual(said, [])                     # premier passage : tout est déjà à l'écran
        find += [{"k": "web", "sev": "warn", "key": "web:2", "name": "B"}, {"k": "tls", "sev": "warn", "key": "tls:3", "name": "C", "ok": 1},
                 {"k": "cert", "sev": "bad", "key": "cert:4", "name": "D"}, {"k": "newport", "sev": "info", "key": "newport:5", "name": "E"}]
        a.track(); a.track(); self.assertEqual([(x[0], x[1], x[2]["name"]) for x in said], [("audit", "warn", "B")])
        gone = find.pop(1); a.track(); find.append(gone); a.track(); self.assertEqual(len(said), 1)            # disparu puis revenu dans la journée
        real, st.clock = st.clock, lambda: real() - 3 * 86400; find.remove(gone); a.track(); st.clock = real; self.app.alerts.last.clear(); find.append(gone); a.track(); self.assertEqual(len(said), 2)

    def test_a_first_pass_without_finding_still_counts(self):
        said = []; self.app.alerts.notify = lambda *x: said.append(x); self.app.t0 -= 601; find = []; self.app.audit = lambda: {"find": find, "score": 100}
        self.app.auditor.track(); find.append({"k": "telnet", "sev": "bad", "key": "telnet:1", "name": "A"}); self.app.auditor.track(); self.assertEqual(len(said), 1)

    def test_the_weekly_summary_leaves_once(self):
        said = []; self.app.notifier = lambda *x: said.append(x); st = self.app.store; now = time.time(); d = time.localtime(now - 1800)
        for sev in ("bad", "warn", "warn"): st.alert_open("ap_down", sev, sev, {})
        self.app.auditor.weekly(now); self.assertEqual(said, [])
        self.assertEqual(self.js("POST", "/api/settings", {"alerts": {"channels": {"webhook": {"on": True, "url": "http://127.0.0.1:1/x"}}, "weekly": {"on": True, "day": d.tm_wday, "hour": d.tm_hour}}})[0], 200)
        self.app.auditor.weekly(now); self.assertEqual(said, []); self.app.t0 -= 601; self.app.auditor.weekly(now); self.app.auditor.weekly(now + 5); self.assertEqual(len(said), 1)
        kind, sev, x, over = said[0]; self.assertEqual((kind, sev, over, x["bad"], x["warn"], x["info"]), ("weekly", "info", False, 1, 2, 0)); self.assertEqual(set(x), {"bad", "warn", "info", "score", "open", "threats"})
        self.app.auditor.sent = None; self.app.auditor.weekly(now + 10); self.assertEqual(len(said), 1)            # un redémarrage ne le renvoie pas

    def test_telegram_is_found_and_tried_from_the_page(self):
        t = lambda src: self.js("POST", "/api/test", {"src": src})[1]; tok = "123456789:" + "Zq_-" * 9
        self.assertEqual(self.js("POST", "/api/chats", {})[1], {"ok": False, "error": "missing"}); self.assertEqual(t("telegram"), {"ok": False, "error": "missing"})
        self.assertEqual(self.js("POST", "/api/settings", {"alerts": {"channels": {"telegram": {"token": tok}}}})[0], 200); self.assertEqual(t("telegram")["error"], "missing")
        with mock.patch.object(alerts, "TELEGRAM", "http://127.0.0.1:1"):
            self.assertEqual(self.js("POST", "/api/chats", {})[1], {"ok": False, "error": "unreachable"})
            self.js("POST", "/api/settings", {"alerts": {"channels": {"telegram": {"chat": "42"}}}}); self.assertEqual(t("telegram"), {"ok": False, "error": "unreachable"})
        for p in ("/api/settings", "/api/boot", "/api/state"): self.assertNotIn(tok, self.req("GET", p)[1] if isinstance(self.req("GET", p)[1], str) else self.req("GET", p)[1].decode())

    def test_the_night_run_starts_alone_and_once(self):
        self.nets(hour=time.localtime().tm_hour); self.app.auditor.step()
        end = time.time() + 5
        while not self.audit()["run"]["last"] and time.time() < end: time.sleep(.02)
        self.assertEqual(len(self.seen), 2); self.app.auditor.step(); time.sleep(.1); self.assertEqual(len(self.seen), 2)

    def test_the_wider_list_is_used_only_when_asked(self):
        got = []
        self.app.auditor.checks.probe = lambda ip, pace=None, ports=None: got.append(ports) or dict(RES)
        self.nets(); self.run_(); self.nets(ports="wide"); self.run_()
        self.assertEqual(got, [None, None, checks.WIDE, checks.WIDE])
        self.assertEqual(self.audit()["run"]["ports"], "wide")

    def test_open_ports_are_listed_by_device(self):
        self.assertEqual(self.js("GET", "/api/opened")[1]["rows"], {})
        self.nets(); self.run_()
        r = self.js("GET", "/api/opened")[1]
        self.assertEqual(sorted(r["rows"]), [self.A, self.B]); self.assertEqual(r["run"]["on"], False)
        self.assertEqual((r["rows"][self.A]["open"], r["rows"][self.A]["new"], r["rows"][self.A]["up"]), ([80], [], True))
        self.app.auditor.checks.probe = lambda ip, pace=None: {**RES, "open": [22, 80]}
        time.sleep(1.1); self.run_({"id": self.A})
        self.assertEqual(self.js("GET", "/api/opened")[1]["rows"][self.A]["new"], [22])

    def test_off_means_off(self):
        self.nets(hour=time.localtime().tm_hour, on=False); self.app.auditor.step(); time.sleep(.1); self.assertEqual(self.seen, [])

    def test_a_stopped_night_is_not_restarted(self):
        self.nets(hour=time.localtime().tm_hour); a = self.app.auditor; go, a.checks.start = a.checks.start, lambda t, e, end=None: end(False) or True
        a.step(); a.checks.start = go; a.step(); time.sleep(.1); self.assertEqual(self.seen, [])


class Settings(unittest.TestCase):
    def test_only_private_networks_of_a_sensible_size(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            c = Config(os.path.join(d, "c.json")); c.update({"audit": {"nets": ["192.168.7.4/24"], "hour": 5}})
            self.assertEqual(c["audit"], {"on": True, "hour": 5, "nets": ["192.168.7.0/24"], "every": 24, "ports": "usual"})
            for n in ("8.8.8.0/24", "10.0.0.0/8", "x"):
                with self.assertRaises(Bad): c.update({"audit": {"nets": [n]}})
            for x in ({"hour": 24}, {"every": 1}, {"every": "24"}, {"ports": "all"}):
                with self.assertRaises(Bad): c.update({"audit": x})
            c.update({"audit": {"every": 168, "ports": "wide"}}); self.assertEqual((c["audit"]["every"], c["audit"]["ports"]), (168, "wide"))


if __name__ == "__main__":
    unittest.main()
