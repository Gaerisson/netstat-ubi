import json, os, shutil, subprocess, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from app import alerts
from app.alerts import Alerts, Notifier, RULES, text, payload, slot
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


TOKEN = "123456789:" + "Ab_-" * 9


class Post(unittest.TestCase):
    """Envoi vers les canaux : un faux serveur local tient lieu de Telegram, de Discord et du webhook."""
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.got, self.status, self.answer = [], 200, {"ok": True, "result": []}
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                me.got.append((self.path, self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()))
                b = json.dumps(me.answer).encode(); self.send_response(me.status); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            do_GET = do_POST
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        p = mock.patch.object(alerts, "TELEGRAM", self.base); p.start(); self.addCleanup(p.stop)
        self.conf = Config(os.path.join(self.d.name, "c.json")); self.conf.update({"lang": "fr"})
        self.now = time.mktime((2026, 12, 29, 12, 0, 0, 0, 0, -1)); self.n = Notifier(self.conf, clock=lambda: self.now)

    def tearDown(self): self.srv.shutdown(); self.srv.server_close(); self.d.cleanup()

    def on(self, name, **c):
        self.conf.update({"alerts": {"channels": {name: {"on": True, **({"token": TOKEN, "chat": "42"} if name == "telegram" else {"url": self.base + "/" + name}), **c}}}})

    def go(self, dt=0): self.now += dt; self.n.flush(); l, self.got[:] = list(self.got), []; return l

    def words(self, dt=0): return [json.loads(b).get("text") or json.loads(b).get("content") for _, b in self.go(dt)]

    def test_telegram_receives_plain_words(self):
        self.on("telegram"); self.n("wan_down", "bad", {"name": "Fibre <b>"}, False); (path, body), = self.go(); d = json.loads(body)
        self.assertEqual(path, f"/bot{TOKEN}/sendMessage"); self.assertEqual(d["chat_id"], 42); self.assertIn("Fibre <b>", d["text"])
        self.assertNotIn("parse_mode", d); self.assertTrue(d["link_preview_options"]["is_disabled"])

    def test_the_token_never_shows(self):
        self.on("telegram"); seen = []
        for st in (400, 401, 403, 404, 409, 429, 500):
            self.status, self.answer = st, {"ok": False, "description": "bad " + TOKEN}; seen.append(self.n.send("telegram", "test", "info", {}, False))
        self.assertEqual(seen, ["tg_chat", "tg_token", "tg_blocked", "tg_token", "tg_hook", "http:429", "http:500"])
        with mock.patch.object(alerts, "TELEGRAM", "http://127.0.0.1:1"): seen.append(self.n.send("telegram", "test", "info", {}, False))
        self.assertEqual(seen[-1], "unreachable"); self.assertNotIn(TOKEN, repr(seen) + repr(self.n.errors) + json.dumps(self.conf.public()))
        self.assertIs(self.conf.public()["alerts"]["channels"]["telegram"]["token"], True)

    def test_chats_are_found_after_a_first_message(self):
        who = lambda i, **k: {"chat": {"id": i, **k}}
        self.on("telegram", chat=""); self.answer = {"ok": True, "result": [
            {"update_id": 1, "message": who(7, type="private", first_name="Ana", last_name="B")}, {"update_id": 2, "my_chat_member": who(-100, type="supergroup", title="Maison")},
            {"update_id": 3, "message": who(7, type="private", first_name="Ana", last_name="B")}, {"update_id": 4, "poll": {}}, "x"]}
        self.assertEqual(self.n.chats(), {"ok": True, "chats": [{"id": "7", "name": "Ana B"}, {"id": "-100", "name": "Maison"}]})
        self.assertEqual(self.got[0][0], f"/bot{TOKEN}/getUpdates"); self.status = 401; self.assertEqual(self.n.chats(), {"ok": False, "error": "tg_token"})

    def test_a_grave_alert_leaves_at_once_the_rest_is_grouped(self):
        self.on("discord"); self.n("new_dev", "info", {"name": "A"}, False); self.n("ap_down", "warn", {"name": "B"}, False)
        self.assertEqual(self.go(), []); self.n("wan_down", "bad", {"name": "Fibre"}, False); l = self.words(); self.assertEqual(len(l), 1); self.assertIn("Fibre", l[0])
        l = self.words(20); self.assertEqual(len(l), 1); self.assertIn(" A", l[0]); self.assertIn(": B", l[0]); self.assertEqual(self.go(60), [])

    def test_a_flood_is_cut_short(self):
        self.on("discord")
        for i in range(260): self.n("new_dev", "info", {"name": f"appareil-{i}", "ip": "192.0.2.1"}, False)
        t, = self.words(20); self.assertLessEqual(len(t), 2000); self.assertIn("et 240 autres", t); self.assertEqual(self.go(60), [])

    def test_a_webhook_keeps_one_message_per_alert(self):
        self.on("webhook"); [self.n("ap_down", "warn", {"name": x}, False) for x in "AB"]
        self.assertEqual([json.loads(b)["data"]["name"] for _, b in self.go(20)], ["A", "B"])

    def test_the_least_severity_is_kept_per_channel(self):
        self.on("discord", min="bad"); self.on("webhook"); self.n("ap_down", "warn", {"name": "A"}, False); self.assertEqual([p for p, _ in self.go(20)], ["/webhook"])

    def test_quiet_hours_span_midnight_and_let_grave_alerts_through(self):
        self.on("telegram"); self.conf.update({"alerts": {"quiet": {"on": True, "from": 22, "to": 7}}}); self.now += 11 * 3600     # 23 h
        self.n("ap_down", "warn", {"name": "A"}, False); self.n("wan_down", "bad", {"name": "F"}, False); l = self.words(60); self.assertEqual(len(l), 1); self.assertIn("F", l[0])
        self.n("wan_down", "bad", {"name": "F"}, True); self.assertEqual(self.go(7 * 3600), []); l = self.words(3600); self.assertEqual(len(l), 1); self.assertIn("23:00", l[0]); self.assertIn("Terminé", l[0])

    def test_equal_quiet_hours_mean_none(self):
        self.on("telegram"); self.conf.update({"alerts": {"quiet": {"on": True, "from": 7, "to": 7}}}); self.n("ap_down", "warn", {"name": "A"}, False); self.assertEqual(len(self.go(20)), 1)

    def test_a_lost_line_is_tried_again(self):
        self.on("telegram"); self.status = 502; self.n("wan_down", "bad", {"name": "Fibre"}, False); self.assertEqual(len(self.go()), 1); self.assertEqual(self.go(30), [])
        self.assertEqual(self.n.errors, {"telegram": "http:502"}); self.status = 200; l = self.words(3600); self.assertEqual(len(l), 1); self.assertIn("12:00", l[0]); self.assertEqual(self.n.errors, {}); self.assertEqual(self.go(3600), [])

    def test_a_refusal_is_not_repeated(self):
        self.on("telegram"); self.status = 403; self.n("wan_down", "bad", {"name": "Fibre"}, False); self.go(); self.assertEqual(self.go(7200), [])

    def test_a_channel_turned_off_forgets_what_waited(self):
        self.on("discord"); self.n("ap_down", "warn", {"name": "A"}, False); self.conf.update({"alerts": {"channels": {"discord": {"on": False}}}}); self.assertEqual(self.go(20), [])
        self.conf.update({"alerts": {"channels": {"discord": {"on": True}}}}); self.assertEqual(self.go(20), [])

    def test_the_weekly_summary_ignores_the_least_severity(self):
        self.on("discord", min="bad"); self.n("weekly", "info", {"bad": 2, "warn": 5, "info": 1, "score": 87, "open": 3, "threats": 0}, False)
        t, = self.words(20); [self.assertIn(x, t) for x in ("2", "5", "87/100", "3")]


class Week(unittest.TestCase):
    AT = {"on": True, "day": 0, "hour": 9}
    def t(self, d, h, m=0): return time.mktime((2026, 12, d, h, m, 0, 0, 0, -1))      # le 28 décembre 2026 est un lundi

    def test_the_summary_is_due_once_and_not_too_late(self):
        want = self.t(28, 9)
        self.assertIsNone(slot(self.AT, 0, self.t(28, 8, 59))); self.assertEqual(slot(self.AT, 0, self.t(28, 9)), want); self.assertEqual(slot(self.AT, 0, self.t(28, 20, 59)), want)
        self.assertIsNone(slot(self.AT, want, self.t(28, 10))); self.assertIsNone(slot(self.AT, 0, self.t(28, 22))); self.assertIsNone(slot({**self.AT, "on": False}, 0, want))
        self.assertEqual(slot({"on": True, "day": 6, "hour": 23}, 0, self.t(28, 1)), self.t(27, 23))


class Found(Kit):
    """Constats de l'audit : un événement par constat nouveau."""
    def test_new_findings_alert_once_with_their_severity(self):
        l = [{"k": "telnet", "sev": "bad", "key": "telnet:1", "name": "Caméra"}, {"k": "late", "sev": "warn", "key": "late:2", "name": "NAS", "days": -3}]
        self.a.found(l); self.assertEqual([(s[0], s[1], s[3]) for s in self.sent], [("audit", "bad", False), ("audit", "warn", False)])
        self.a.found(l); self.assertEqual(len(self.sent), 2); self.assertEqual(self.a.active(), []); self.assertEqual(len(self.st.alerts()), 2)
        self.assertIn("Telnet", text("audit", self.sent[0][2], "fr")); self.assertIn("Caméra", text("audit", self.sent[0][2], "fr"))

    def test_the_rule_can_be_turned_off(self):
        self.conf.update({"alerts": {"rules": {"audit": {"on": False}}}}); self.a.found([{"k": "telnet", "sev": "bad", "key": "x", "name": "A"}]); self.assertEqual(self.sent, [])

    def test_every_finding_has_words_in_both_languages(self):
        for k in alerts.FOUND:
            for l in ("fr", "en"):
                t = text("audit", {"k": k, "name": "Caméra", "what": "Redis"}, l)
                with self.subTest(k=k, l=l): self.assertGreater(len(t), 15); self.assertNotIn("{", t); self.assertEqual("Caméra" in t, k != "upnp")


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
