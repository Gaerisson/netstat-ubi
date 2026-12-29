"""Home Assistant de bout en bout : réglages, état publié, événements, présence, et rien de secret qui sorte."""
import json, time, unittest
from types import SimpleNamespace as NS
from app.config import Bad, Config
from app.server import App
from app.modules.mqtt import CONFIG, STATE, STATUS
from demo.broker import Broker
from tests.test_server import Web
import os, tempfile

USER, PW, BOT = "netstat-compte-9f3", "mot-de-passe-mqtt-7c1", "123456:jeton-telegram-abcdefghijklmnopqrstuvwx"


def until(f, secs=6):
    end = time.monotonic() + secs
    while not (x := f()):
        if time.monotonic() > end:
            raise AssertionError("rien n'est venu à temps")
        time.sleep(.02)
    return x


class Settings(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.c = Config(os.path.join(d.name, "c.json"))
        self.c.update({"mqtt": {"enabled": True, "host": "192.168.0.5", "tls": True, "user": USER, "password": PW}}); self.c.pin("mqtt", "abc")

    def refused(self, patch):
        with self.assertRaises(Bad) as x: self.c.update({"mqtt": patch})
        return x.exception.args

    def test_off_and_empty_by_default(self):
        with tempfile.TemporaryDirectory() as d: c = Config(os.path.join(d, "c.json"))["mqtt"]
        self.assertEqual((c["enabled"], c["host"], c["port"], c["tls"], c["user"], c["password"]), (False, "", 1883, False, "", ""))

    def test_the_account_never_follows_to_another_address(self):
        for p in ({"host": "10.0.0.9"}, {"port": 1884}, {"tls": False}, {"host": "10.0.0.9", "user": "autre"}, {"host": "10.0.0.9", "password": "autre"}):
            self.assertIn("secret", self.refused(p))
        self.assertEqual(self.c["mqtt"]["host"], "192.168.0.5")

    def test_a_retyped_account_moves_and_forgets_the_certificate(self):
        self.c.update({"mqtt": {"host": "10.0.0.9", "user": USER, "password": "autre"}})
        self.assertEqual((self.c["mqtt"]["host"], self.c["mqtt"]["pin"]), ("10.0.0.9", ""))

    def test_an_erased_account_may_move(self):
        self.c.update({"mqtt": {"host": "10.0.0.9", "user": None, "password": None}}); self.assertEqual(self.c["mqtt"]["user"], "")

    def test_strange_values_are_refused(self):
        for p in ({"host": "a b"}, {"host": "http://x"}, {"port": 0}, {"port": 70000}, {"tls": "oui"}, {"autre": 1}): self.refused(p)

    def test_presence_is_chosen_device_by_device(self):
        self.c.update({"devices": {"aa:bb:cc:dd:ee:ff": {"track": True}}}); self.assertIs(self.c["devices"]["aa:bb:cc:dd:ee:ff"]["track"], True)

    def test_the_account_is_not_shown(self):
        s = json.dumps(self.c.public()); self.assertNotIn(USER, s); self.assertNotIn(PW, s); self.assertIs(self.c.public()["mqtt"]["user"], True)


class Live(Web):
    def setUp(self):
        super().setUp(); self.b = Broker(USER, PW); self.addCleanup(self.b.close)

    def prepare(self, path): Config(path)

    def on(self, **k):
        s, r = self.js("POST", "/api/settings", {"mqtt": {"enabled": True, "host": "127.0.0.1", "port": self.b.port, "user": USER, "password": PW, **k}})
        self.assertEqual(s, 200, r)

    def state(self): return json.loads(self.b.retained.get(STATE) or b"{}")

    def test_it_appears_and_goes_with_the_switch(self):
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online" and self.state())
        s = self.state(); self.assertIn("score", s); self.assertIsNone(s["internet"]); self.assertIsNone(s["devices"]); self.assertEqual(s["serious"], "OFF")
        self.assertIsNone(self.app.status()["modules"]["mqtt"]["error"])
        self.js("POST", "/api/settings", {"mqtt": {"enabled": False}}); until(lambda: not any(self.b.retained.values()))

    def test_restarting_or_another_setting_keeps_the_entities(self):
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online")
        self.js("POST", "/api/settings", {"lang": "en"}); time.sleep(.2); self.assertTrue(self.b.retained.get(CONFIG))
        self.app.run["mqtt"][2].set(); until(lambda: self.b.retained.get(STATUS) == b"offline"); self.assertTrue(self.b.retained[CONFIG])

    def test_moving_to_another_broker_cleans_the_old_one(self):
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online"); old = self.b
        self.b = Broker(USER, PW); self.addCleanup(self.b.close)
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online"); self.assertFalse(any(old.retained.values()))

    def test_alerts_become_events_even_without_any_channel(self):
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online"); n = self.app.alerts.notify
        n("new_dev", "info", {"name": "Tablette", "ip": "192.168.0.77"}, False); n("c2", "bad", {"name": "Caméra", "dst": "203.0.113.9"}, False)
        n("wan_down", "bad", {"name": "Fibre"}, False); n("wan_down", "bad", {"name": "Fibre"}, True); n("risky", "warn", {"name": "PC"}, False)
        got = lambda: [(t.rsplit("/", 1)[1], json.loads(p)) for t, p, *_ in self.b.seen if t.startswith("netstat_ubi/event/")]
        until(lambda: len(got()) == 4); time.sleep(.1); g = got()
        self.assertEqual([(t, x["event_type"]) for t, x in g], [("new_device", "new"), ("threat", "c2"), ("outage", "down"), ("outage", "up")])
        self.assertEqual((g[0][1]["name"], g[0][1]["ip"]), ("Tablette", "192.168.0.77")); self.assertTrue(all(x["text"] and x["severity"] for _, x in g))
        until(lambda: "PC" in (self.state().get("last") or ""))

    def test_the_last_alert_is_known_after_a_restart(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            a = App(self.env, d); self.assertIsNone(a.ha_last)
            a.store.alert_open("new_dev", "info", "x", {"name": "Tablette", "ip": "1.2.3.4"}); a.store.alert_open("weekly", "info", "", {}); a.close()
            b = App(self.env, d); self.addCleanup(b.close)
            self.assertIn("Tablette", b._ha_facts()["last"]); b.close()

    def test_figures_come_from_the_gateway(self):
        a = self.app; self.gateway(True); a.ha_score = time.time(), (80, 2)
        h = int(time.time() // 3600); a.store.hours = lambda: [{"h": h - 24, "k": "dns", "a": 900, "b": 0}, {"h": h - 23, "k": "dns", "a": 75, "b": 25}, {"h": h, "k": "fw", "a": 9, "b": 9}]
        f = a._ha_facts()
        self.assertEqual((f["devices"], f["wan"], f["down"], f["up"], f["latency"], f["internet"], f["dns"], f["dns_blocked"]), (1, "ISP 1", 12.3, 4, 9, "ON", 100, 25))
        self.gateway(False); f = a._ha_facts()
        self.assertEqual([f[k] for k in ("devices", "wan", "down", "up", "latency", "internet")], [None] * 6)

    def gateway(self, fresh, on=True):
        c = {"id": "aa:bb:cc:dd:ee:ff", "ip": "192.168.0.20", "name": "Téléphone", "on": on}
        net = {"fresh": fresh, "clients": [c, {**c, "id": "11:22:33:44:55:66", "ip": "192.168.0.21", "on": False}], "wans": [{"id": "WAN", "name": "ISP 1", "up": True, "active": True, "lat": 9, "down": 12.3, "upl": 4},
               {"id": "WAN2", "name": "ISP 2", "up": False, "active": False, "lat": None, "down": 0, "upl": 0}]}
        self.app.net = lambda: net; self.app.source = lambda n, old=type(self.app).source: NS(net=net, retry=NS(error=None if fresh else "unreachable", last=1)) if n == "unifi" else old(self.app, n)

    def test_presence_follows_the_gateway_and_only_when_asked(self):
        self.js("POST", "/api/settings", {"devices": {"AA:BB:CC:DD:EE:FF": {"track": True}, "192.168.0.21": {"track": True, "name": "PC"}, "11:22:33:44:55:77": {"name": "Muet"}}})
        self.gateway(True); t = self.app._ha_tracked()
        self.assertEqual(t, {"aa_bb_cc_dd_ee_ff": ("Téléphone", True), "192_168_0_21": ("PC", False)})
        self.gateway(False); self.assertEqual({v[1] for v in self.app._ha_tracked().values()}, {None})

    def test_the_trial_says_what_is_wrong_and_publishes_nothing(self):
        t = lambda **k: self.js("POST", "/api/test", {"src": "mqtt", "host": "127.0.0.1", "port": self.b.port, "user": USER, "password": PW, **k})[1]
        self.assertTrue(t()["ok"]); self.assertEqual(self.b.seen, [])
        self.assertEqual(t(password="faux")["error"], "auth"); self.assertEqual(t(host="")["error"], "missing")
        self.assertEqual(self.js("POST", "/api/test", {"src": "mqtt", "host": "a b"})[0], 400)

    def test_the_trial_never_takes_the_saved_account_elsewhere(self):
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online")
        spy = Broker(); self.addCleanup(spy.close)
        r = self.js("POST", "/api/test", {"src": "mqtt", "host": "127.0.0.1", "port": spy.port, "user": "", "password": ""})[1]
        self.assertEqual((r["error"], spy.connects), ("secret", []))
        self.assertTrue(self.js("POST", "/api/test", {"src": "mqtt", "host": "127.0.0.1", "port": self.b.port})[1]["ok"])

    def test_a_changed_certificate_can_be_trusted_again(self):
        self.on(); self.app.conf.pin("mqtt", "abc"); self.assertEqual(self.js("POST", "/api/trust", {"src": "mqtt"})[0], 200); self.assertEqual(self.app.conf["mqtt"]["pin"], "")

    def test_no_secret_ever_leaves(self):
        def broken(*a, **k): raise OSError(f"{BOT} {USER} {PW}")
        self.app.notifier._call = broken; out = []
        see = lambda *a: out.append(self.req(*a)[1])
        see("POST", "/api/settings", {"alerts": {"channels": {"telegram": {"on": True, "token": BOT, "chat": "42"}}}})
        self.on(); until(lambda: self.b.retained.get(STATUS) == b"online")
        see("POST", "/api/test", {"src": "telegram"}); see("POST", "/api/test", {"src": "mqtt"}); see("POST", "/api/test", {"src": "mqtt", "host": "10.9.9.9"})
        see("POST", "/api/settings", {"mqtt": {"host": "10.9.9.9"}}); see("POST", "/api/settings", {"mqtt": {"port": "x"}})
        self.b.close(); until(lambda: self.app.source("mqtt").retry.error)
        see("POST", "/api/test", {"src": "mqtt"})
        for p in ("boot", "settings", "modules", "audit", "alerts", "threats", "monitors", "usage"): see("GET", "/api/" + p)
        out.append(json.dumps(self.app.status(), ensure_ascii=False))
        out.append(self.b.retained.get(CONFIG, b"") + self.b.retained.get(STATE, b""))
        text = b"\n".join(x if isinstance(x, bytes) else str(x).encode() for x in out).decode("utf-8", "replace")
        self.assertIn("mqtt", text)
        for s in (BOT, BOT.split(":")[1], USER, PW): self.assertNotIn(s, text)


if __name__ == "__main__":
    unittest.main()
