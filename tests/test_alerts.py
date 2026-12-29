import json, os, shutil, subprocess, tempfile, unittest
from app.alerts import Alerts, RULES, text, payload
from app.config import Config
from app.store import Store

WAN = {"id": "WAN", "name": "Fibre", "up": True, "active": True, "lat": 5.0}


class Kit(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.now = 1.8e9; self.sent = []
        self.conf = Config(os.path.join(self.d.name, "c.json")); self.st = Store(os.path.join(self.d.name, "n.db"), clock=lambda: self.now)
        self.a = Alerts(self.conf, self.st, lambda *x: self.sent.append(x), clock=lambda: self.now)

    def tearDown(self): self.st.close(); self.d.cleanup()

    def tick(self, dt=5, **f):
        self.now += dt; self.a.check({"wans": [], "aps": [], "gateway": {}, "new": [], "lan_out": [], "burst": 0, "silent": 0, "sources": {}, "disk": None, **f})
        return sorted(x["kind"] for x in self.a.active())


class Check(Kit):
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

    def test_an_outage_alerts_from_the_chosen_level(self):
        f = lambda n: [{"id": "discord", "name": "Discord", "level": n}]
        self.assertEqual(self.tick(outages=f(1)), []); self.assertEqual(self.tick(outages=f(2)), ["outage"])
        self.assertEqual(self.tick(outages=None), ["outage"]); self.assertEqual(self.tick(outages=f(0)), [])
        self.assertEqual(text("outage", {"name": "Discord", "value": 2}, "fr"), "Panne signalée chez Discord")
        self.conf.update({"alerts": {"rules": {"outage": {"value": 1}}}}); self.assertEqual(self.tick(outages=f(1)), ["outage"])

    def test_malware_findings_have_words_in_both_languages(self):
        cases = {"c2": ({"dst": "45.66.77.88"}, "45.66.77.88"), "malware": ({"dom": "evil.example"}, "evil.example"), "beacon": ({"dst": "45.1.1.1", "every": 60}, "45.1.1.1"),
                 "spam": ({"dst": "1.2.3.4", "port": 25}, "25"), "dga": ({"count": 41}, "41"), "exfil": ({"value": 12, "usual": 0.5}, "12")}
        for kind, (data, seen) in cases.items():
            for lang in ("fr", "en"):
                t = text(kind, {**data, "name": "Tablette"}, lang)
                with self.subTest(kind=kind, lang=lang):
                    self.assertIn(seen, t); self.assertIn("Tablette", t); self.assertNotIn("infect", t.lower())

    def test_an_old_reputation_list_alerts_until_it_is_read_again(self):
        f = [{"id": "feodo", "ok": 1}]
        self.assertEqual(self.tick(intel=f), ["intel_old"]); self.assertIn("Feodo", text("intel_old", self.a.active()[0]["data"], "fr"))
        self.assertEqual(self.tick(intel=None), ["intel_old"]); self.assertEqual(self.tick(intel=[]), [])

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


@unittest.skipUnless(shutil.which("node"), "node absent")
class Wall(Kit):
    """Alerte plein écran des écrans d'affichage : le serveur choisit, tous les écrans montrent la même chose."""

    def wall(self): return [x["kind"] for x in self.a.wall()]
    def conf_wall(self, **w): self.conf.update({"alerts": {"wall": w}})
    def down(self): return {"wans": [{**WAN, "up": False}]}

    def test_a_grave_alert_covers_the_screens_until_it_ends(self):
        self.conf_wall(secs=0); self.tick(**self.down()); self.assertEqual(self.wall(), [])
        self.tick(60, **self.down()); self.assertEqual(self.wall(), ["wan_down"])
        self.tick(7200, **self.down()); self.assertEqual(self.wall(), ["wan_down"])
        self.tick(wans=[WAN]); self.assertEqual(self.wall(), [])

    def test_it_leaves_after_the_chosen_time(self):
        self.conf_wall(secs=60); self.tick(**self.down()); self.tick(30, **self.down())
        self.tick(59, **self.down()); self.assertEqual(self.wall(), ["wan_down"])
        self.tick(2, **self.down()); self.assertEqual(self.wall(), []); self.assertEqual(len(self.a.active()), 1)

    def test_a_lesser_alert_shows_only_from_the_chosen_severity(self):
        f = {"gateway": {"cpu": 99}}; self.tick(**f); self.tick(120, **f)
        self.assertEqual(len(self.a.active()), 1); self.assertEqual(self.wall(), [])
        self.conf_wall(min="warn"); self.assertEqual(self.wall(), ["gw_cpu"])

    def test_a_type_can_be_forced_or_kept_off(self):
        self.conf.update({"alerts": {"rules": {"gw_cpu": {"wall": "yes"}, "wan_down": {"wall": "no"}}}})
        f = {**self.down(), "gateway": {"cpu": 99}}; self.tick(**f); self.tick(120, **f); self.assertEqual(self.wall(), ["gw_cpu"])

    def test_switched_off_shows_nothing(self):
        self.conf_wall(on=False); self.tick(**self.down()); self.tick(60, **self.down()); self.assertEqual(self.wall(), [])

    def test_seen_leaves_every_screen_but_stays_active(self):
        self.tick(**self.down()); self.tick(60, **self.down()); x = self.a.wall()[0]
        self.assertTrue(self.a.ack([x])); self.assertEqual(self.wall(), []); self.assertEqual(len(self.a.active()), 1)
        self.assertFalse(self.a.ack([x]))
        self.tick(wans=[WAN]); self.tick(**self.down()); self.tick(60, **self.down()); self.assertEqual(self.wall(), ["wan_down"])

    def test_a_one_off_event_shows_too_then_leaves(self):
        self.tick(lan_out=[{"id": "x", "name": "TV"}]); self.assertEqual(self.wall(), ["lan_out"])
        self.assertTrue(self.a.ack(self.a.wall())); self.assertEqual(self.wall(), [])
        self.conf_wall(secs=0); self.tick(3600, lan_out=[{"id": "y", "name": "PC"}]); self.assertEqual(self.wall(), ["lan_out"])
        self.tick(3601); self.assertEqual(self.wall(), [])

    def test_the_gravest_then_the_newest_comes_first(self):
        self.conf_wall(min="info", secs=0); self.tick(gateway={"cpu": 99}); self.tick(120, gateway={"cpu": 99})
        self.tick(gateway={"cpu": 99}, lan_out=[{"id": "x", "name": "TV"}]); self.tick(gateway={"cpu": 99}, lan_out=[{"id": "y", "name": "PC"}])
        self.assertEqual([(x["kind"], x["dev"]) for x in self.a.wall()], [("lan_out", "y"), ("lan_out", "x"), ("gw_cpu", self.a.wall()[2]["dev"])])


class Page(unittest.TestCase):
    def test_every_rule_has_its_words_in_the_page(self):
        js = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "i18n.js")
        with open(js, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({json.dumps(list(RULES))}.map(k => [alertText(k, {{}}) !== k, ruleName(k)])));"
        r = subprocess.run([shutil.which("node"), "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        for (k, (_, value, _)), (said, name) in zip(RULES.items(), json.loads(r.stdout)):
            with self.subTest(k):
                self.assertTrue(said); self.assertNotEqual(name[0], k); self.assertEqual(len(name), 1 if value is None else 2)       # sans unité, le seuil ne serait pas réglable


if __name__ == "__main__": unittest.main()
