import tempfile, os, unittest
from app.alerts import Alerts, RULES, text, payload
from app.config import Config
from app.store import Store

WAN = {"id": "WAN", "name": "Fibre", "up": True, "active": True, "lat": 5.0}


class Check(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.now = 1.8e9; self.sent = []
        self.conf = Config(os.path.join(self.d.name, "c.json")); self.st = Store(os.path.join(self.d.name, "n.db"), clock=lambda: self.now)
        self.a = Alerts(self.conf, self.st, lambda *x: self.sent.append(x), clock=lambda: self.now)

    def tearDown(self): self.st.close(); self.d.cleanup()

    def tick(self, dt=5, **f):
        self.now += dt; self.a.check({"wans": [], "aps": [], "gateway": {}, "new": [], "lan_out": [], "burst": 0, "silent": 0, "sources": {}, "disk": None, **f})
        return sorted(x["kind"] for x in self.a.active())

    def test_wan_down_opens_after_a_moment_then_resolves(self):
        dn = [{**WAN, "up": False}]
        self.assertEqual(self.tick(wans=dn), []); self.assertEqual(self.tick(20, wans=dn), ["wan_down"]); self.assertEqual(self.tick(wans=dn), ["wan_down"])
        self.assertEqual(self.tick(wans=[WAN]), []); self.assertEqual([(s[0], s[3]) for s in self.sent], [("wan_down", False), ("wan_down", True)])
        self.assertIsNotNone(self.st.alerts()[0]["end"])

    def test_wan_never_plugged_in_is_not_an_outage(self):
        w = {**WAN, "id": "WAN2", "up": False, "active": False, "ever": False}
        self.tick(wans=[w]); self.assertEqual(self.tick(60, wans=[w]), [])

    def test_a_monitor_down_opens_at_once_then_resolves(self):
        dn = {"down": [{"id": "a", "name": "NAS"}], "certs": []}
        self.assertEqual(self.tick(monitors=dn), ["mon_down"]); self.assertEqual(self.tick(monitors={"down": [], "certs": []}), [])
        self.assertEqual([(s[0], s[3]) for s in self.sent], [("mon_down", False), ("mon_down", True)])

    def test_certificates_warn_under_the_threshold_only(self):
        f = lambda n: {"down": [], "certs": [{"id": "a", "name": "site.test", "days": n}]}
        self.assertEqual(self.tick(monitors=f(15)), []); self.assertEqual(self.tick(monitors=f(14)), ["cert_exp"])
        self.assertEqual(self.a.active()[0]["data"], {"name": "site.test", "value": 14})
        self.tick(monitors=f(-3)); self.assertEqual(self.a.active()[0]["data"]["value"], -3)
        d = {"name": "site.test", "value": -3}
        self.assertEqual(text("cert_exp", d, "fr"), "Certificat expiré : site.test"); self.assertEqual(text("cert_exp", d, "en"), "Certificate expired: site.test")

    def test_short_lived_certificates_warn_in_their_last_quarter(self):
        f = lambda n, life: {"down": [], "certs": [{"id": "a", "name": "site.test", "days": n, "life": life}]}
        self.assertEqual(self.tick(monitors=f(6, 6.7)), []); self.assertEqual(self.tick(monitors=f(2, 6.7)), [])   # renouvelé à mi-vie : rien d'anormal
        self.assertEqual(self.tick(monitors=f(1, 6.7)), ["cert_exp"]); self.assertEqual(self.tick(monitors=f(6, 6.7)), [])
        self.assertEqual(self.tick(monitors=f(-1, 6.7)), ["cert_exp"]); self.assertEqual(self.tick(monitors=f(15, 90)), [])
        self.assertEqual(self.tick(monitors=f(14, 90)), ["cert_exp"])

    def test_failover_is_a_single_event(self):
        a, b = {**WAN}, {**WAN, "id": "WAN2", "name": "4G", "active": False}
        self.tick(wans=[a, b]); self.tick(wans=[{**a, "active": False}, {**b, "active": True}])
        self.assertEqual([s[0] for s in self.sent], ["wan_switch"]); self.assertEqual(self.sent[0][2]["name"], "4G"); self.assertEqual(self.a.active(), [])

    def test_threshold_and_switching_off(self):
        self.conf.update({"alerts": {"rules": {"gw_cpu": {"on": True, "value": 50}}}})
        self.tick(gateway={"cpu": 60}); self.assertEqual(self.tick(90, gateway={"cpu": 60}), ["gw_cpu"])
        self.conf.update({"alerts": {"rules": {"gw_cpu": {"on": False}}}}); self.assertEqual(self.tick(gateway={"cpu": 60}), [])

    def test_cooldown_keeps_the_history_but_not_the_noise(self):
        for _ in range(3): self.tick(60, lan_out=[{"id": "x", "name": "TV"}])
        self.assertEqual(len(self.sent), 1)
        self.tick(3600, lan_out=[{"id": "x", "name": "TV"}]); self.assertEqual(len(self.sent), 2)

    def test_restart_does_not_leave_alerts_open(self):
        dn = [{**WAN, "up": False}]; self.tick(wans=dn); self.tick(60, wans=dn)
        b = Alerts(self.conf, self.st, lambda *x: None, clock=lambda: self.now); self.assertEqual(b.active(), []); self.assertIsNotNone(self.st.alerts()[0]["end"])

    def test_every_rule_reads_in_both_languages(self):
        for k in RULES:
            for l in ("fr", "en"): self.assertTrue(text(k, {"name": "A", "value": 3}, l)); self.assertNotIn("{", text(k, {"name": "A", "value": 3}, l))

    def test_channel_payloads(self):
        u, h, b = payload("ntfy", "https://n/t", "wan_down", "bad", {"name": "É"}, False, "fr"); self.assertIn("É", b.decode()); self.assertTrue(all(v.isascii() for v in h.values()))
        self.assertIn(b'"content"', payload("discord", "u", "wan_down", "bad", {"name": "@everyone"}, False, "en")[2]); self.assertIn(b'"parse": []', payload("discord", "u", "wan_down", "bad", {}, False, "en")[2])
        self.assertIn(b'"kind"', payload("webhook", "u", "wan_down", "bad", {}, True, "en")[2])


if __name__ == "__main__": unittest.main()
