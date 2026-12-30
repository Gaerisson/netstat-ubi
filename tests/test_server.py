import gzip, http.client, json, os, tempfile, threading, time, unittest, unittest.mock, urllib.parse
from app.config import DEFAULT, Config
from app.server import App, make
from tests import test_modules as mods
from tests.test_snmp import Fake, data
from tests.test_store import ev

PW = "mot de passe de test"
UNIFI = {"device": [{"type": "udm", "mac": "aa:01", "name": "GW", "state": 1, "wan1": {"ifname": "eth6", "up": True, "is_uplink": True, "rx_bytes-r": 1000000, "tx_bytes-r": 0},
                     "wan2": {"ifname": "eth1", "up": True}}],
         "sta": [{"mac": "aa:02", "ip": "192.168.1.2", "name": "PC", "is_wired": True}, {"mac": "aa:03", "ip": "192.168.1.3", "name": "TV", "is_wired": True}], "health": []}


def unifi(path):
    if "/device/" in path:
        return {"meta": {"rc": "ok"}, "data": [d for d in UNIFI["device"] if d["mac"] == path.rsplit("/", 1)[1]]}
    return {"meta": {"rc": "ok"}, "data": UNIFI[path.rsplit("/", 1)[1]]}


class Web(unittest.TestCase):
    env = {"WEB_PORT": "0", "SYSLOG_PORT": "0"}

    def prepare(self, path): Config(path).set_password(PW)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.prepare(os.path.join(self.dir.name, "config.json"))
        self.app = App(self.env, self.dir.name); self.app.start()
        self.srv = make(self.app, "127.0.0.1", 0); self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close(); self.app.close(); self.dir.cleanup()

    def req(self, m, p, body=None, **h):
        if m == "POST":
            h = {"X-NetStat": "1", "Content-Type": "application/json", **h}
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(m, p, json.dumps(body) if body is not None else None, {k.replace("_", "-"): v for k, v in h.items()}); r = c.getresponse(); d = r.read(); c.close()
        return r, d

    def js(self, *a, **k):
        r, d = self.req(*a, **k)
        return r.status, json.loads(d)

    def stream(self, last=None, **h):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/api/stream?every=1", headers={**h, **({"Last-Event-ID": str(last)} if last else {})})
        r = c.getresponse()
        self.addCleanup(lambda: (r.close(), c.close()))
        return r

    def msg(self, r):
        i = d = None
        while True:
            l = r.readline().decode()
            if l.startswith("id:"): i = int(l[3:])
            elif l.startswith("data:"): d = json.loads(l[5:])
            elif d is not None: return i, d


class WithPassword(Web):
    def cookie(self):
        r, _ = self.req("POST", "/api/login", {"password": PW}); self.assertEqual(r.status, 200)
        s = r.getheader("Set-Cookie"); self.assertIn("HttpOnly", s); self.assertIn("SameSite=Strict", s)
        return s.split(";")[0]

    def test_nothing_without_password(self):
        for p in ("/api/stream", "/api/search?q=a", "/api/settings", "/api/export.csv", "/api/series?k=cpu", "/api/diary", "/api/dns", "/api/alerts", "/api/hours", "/api/device?ip=192.168.1.2"):
            self.assertEqual(self.req("GET", p)[0].status, 401, p)
            self.assertEqual(self.req("GET", p, Cookie="netstat=9999999999.a.b")[0].status, 401)
        for p in ("/api/settings", "/api/test", "/api/access", "/api/trust", "/api/seen", "/api/alert", "/api/chats"): self.assertEqual(self.req("POST", p, {})[0].status, 401, p)
        self.assertEqual(self.js("GET", "/api/boot")[1]["need"], "login")
        self.assertEqual(self.req("POST", "/api/setup", {"mode": "open"})[0].status, 409)
        self.assertEqual(self.js("GET", "/healthz"), (200, {"ok": True}))

    def test_attempts_limited(self):
        s = [self.req("POST", "/api/login", {"password": "x"})[0].status for _ in range(6)]
        self.assertEqual(s, [403] * 5 + [429])
        self.assertEqual(self.req("POST", "/api/login", {"password": PW})[0].status, 429)

    def test_bad_requests(self):
        for b in ([], {"password": 3}, {}): self.assertEqual(self.req("POST", "/api/login", b)[0].status, 400)
        self.assertEqual(self.req("POST", "/api/login", {"password": "x" * 70000})[0].status, 413)

    def test_new_password_closes_other_sessions(self):
        a, b = self.cookie(), self.cookie()
        self.assertEqual(self.req("POST", "/api/access", {"mode": "password", "password": "un autre mot", "current": "faux"}, Cookie=a)[0].status, 403)
        r, _ = self.req("POST", "/api/access", {"mode": "password", "password": "un autre mot", "current": PW}, Cookie=a); self.assertEqual(r.status, 200)
        self.assertEqual(self.req("GET", "/api/settings", Cookie=b)[0].status, 401)
        self.assertEqual(self.req("GET", "/api/settings", Cookie=r.getheader("Set-Cookie").split(";")[0])[0].status, 200)

    def test_session_survives_restart(self):
        ck = self.cookie(); other = App(self.env, self.dir.name)
        self.assertTrue(other.auth.valid(ck.split("=", 1)[1])); other.close()


class FirstRun(Web):
    def prepare(self, path): pass

    def test_open_at_once_and_guided(self):
        b = self.js("GET", "/api/boot")[1]; self.assertEqual((b["need"], b["mode"]), ("setup", "open"))
        self.assertEqual(self.req("GET", "/api/settings")[0].status, 200)
        self.assertEqual(self.req("GET", "/api/settings", Host="piege.example")[0].status, 403)
        self.assertEqual(self.req("POST", "/api/setup", {"mode": "open"})[0].status, 200)
        self.assertEqual(self.js("GET", "/api/boot")[1]["need"], ""); self.assertEqual(self.req("POST", "/api/setup", {"mode": "open"})[0].status, 409)

    def test_password_can_be_chosen_from_the_start(self):
        r, _ = self.req("POST", "/api/setup", {"mode": "password", "password": PW}); self.assertEqual(r.status, 200)
        ck = r.getheader("Set-Cookie").split(";")[0]
        self.assertEqual(self.req("GET", "/api/settings", Cookie=ck)[0].status, 200); self.assertEqual(self.req("GET", "/api/settings")[0].status, 401)


class Undecided(Web):
    """Fichier de réglages sans choix d'accès : l'installation n'est ni ouverte ni protégée, il faut choisir."""
    def prepare(self, path):
        with open(path, "w") as f: f.write("{}")

    def test_wizard_then_ready(self):
        self.assertEqual(self.js("GET", "/api/boot")[1]["need"], "setup")
        self.assertEqual(self.req("GET", "/api/settings")[0].status, 401)
        self.assertEqual(self.js("POST", "/api/setup", {"mode": "password", "password": "court"})[1]["error"], "password")
        r, _ = self.req("POST", "/api/setup", {"mode": "password", "password": PW}); self.assertEqual(r.status, 200)

    def test_open_access_must_be_chosen(self):
        self.assertEqual(self.req("POST", "/api/setup", {})[0].status, 400)
        self.assertEqual(self.req("POST", "/api/setup", {"mode": "open"})[0].status, 200); self.assertEqual(self.req("GET", "/api/settings")[0].status, 200)

    def test_not_from_another_site(self):
        self.assertEqual(self.req("POST", "/api/setup", {"mode": "open"}, Host="piege.example")[0].status, 403)


class IgnoredVariables(Web):
    """Tout se règle dans la page : une variable d'environnement ne change ni l'accès ni les sources."""
    env = {**Web.env, "NETSTAT_PASSWORD": PW, "NETSTAT_AUTH": "off", "UNIFI_URL": "https://192.168.1.1", "UNIFI_API_KEY": "k", "ADGUARD_URL": "http://192.168.1.2",
           "HA_URL": "http://192.168.1.3", "HA_TOKEN": "t", "SYSLOG_FROM": "192.168.1.1", "CAMERAS": "192.168.1.60"}

    def prepare(self, path): pass

    def test_first_start_is_the_same_for_everybody(self):
        self.assertEqual(self.app.conf.d, DEFAULT)
        self.assertEqual(self.js("GET", "/api/boot")[1]["need"], "setup")


class Open(Web):
    def prepare(self, path):
        with open(path, "w") as f: json.dump({"setup": True, "auth": {"mode": "open", "hash": ""}}, f)

    def test_only_reachable_by_known_address(self):
        for h in ("piege.example", "piege.example:8095", "192.168.1.21.piege.example", "[", ""):
            for p in ("/", "/api/search?q=a", "/api/stream", "/api/settings"): self.assertEqual(self.req("GET", p, Host=h)[0].status, 403, h)
        for h in ("192.168.1.21:8095", "localhost:8095", "[::1]:8095"): self.assertEqual(self.req("GET", "/", Host=h)[0].status, 200, h)
        self.req("POST", "/api/settings", {"hosts": ["netstat.example"]}); self.assertEqual(self.req("GET", "/", Host="netstat.example")[0].status, 200)

    def test_incidents_are_seen_and_snoozed_from_the_page(self):
        self.app.alerts._event("lan_out", "x", {"name": "TV"}, self.app.alerts.clock())
        x, = json.loads(self.req("GET", "/api/alerts")[1])["rows"]; self.assertEqual((x["kind"], x["ack"], x["until"]), ("lan_out", False, 0))
        for bad in ({}, {"ids": []}, {"ids": ["1"], "seen": True}, {"ids": x["ids"]}, {"kind": "nope", "dev": "", "hours": 1}, {"kind": "lan_out", "dev": "x", "hours": 9999}, {"kind": "lan_out", "dev": 1, "hours": 1}):
            self.assertEqual(self.req("POST", "/api/alert", bad)[0].status, 400, bad)
        r, d = self.req("POST", "/api/alert", {"ids": x["ids"], "seen": True}); self.assertEqual(r.status, 200); self.assertTrue(json.loads(d)["rows"][0]["ack"])
        r, d = self.req("POST", "/api/alert", {"kind": "lan_out", "dev": "x", "hours": 24}); self.assertGreater(json.loads(d)["rows"][0]["until"], 0)
        r, d = self.req("POST", "/api/alert", {"kind": "lan_out", "dev": "x", "hours": 0}); self.assertEqual(json.loads(d)["rows"][0]["until"], 0)

    def test_an_alert_seen_on_one_screen_leaves_them_all(self):
        self.app.alerts._event("lan_out", "x", {"name": "TV"}, self.app.alerts.clock()); l = self.app.status()["wall"]
        self.assertEqual([a["kind"] for a in l], ["lan_out"])
        for bad in ({}, {"items": []}, {"items": ["x"]}, {"items": [{"kind": "lan_out", "dev": "x", "t": "1"}]}, {"items": l * 21}):
            self.assertEqual(self.req("POST", "/api/seen", bad)[0].status, 400, bad)
        r, d = self.req("POST", "/api/seen", {"items": l}); self.assertEqual(r.status, 200); self.assertEqual(json.loads(d), {"wall": []})
        self.assertEqual(self.app.status()["wall"], []); self.assertEqual(len(self.app.store.alerts()), 1)

    def test_write_needs_our_own_page(self):
        self.assertEqual(self.req("POST", "/api/settings", {"theme": "neon"}, X_NetStat="")[0].status, 403)
        self.assertEqual(self.req("POST", "/api/settings", {"theme": "neon"}, Origin="http://piege.example")[0].status, 403)
        self.assertEqual(self.req("POST", "/api/settings", {"theme": "neon"}, Origin=f"http://127.0.0.1:{self.port}")[0].status, 200)

    def test_files(self):
        r, d = self.req("GET", "/"); self.assertEqual(r.status, 200); self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        r2, d2 = self.req("GET", "/", Accept_Encoding="gzip"); self.assertEqual(gzip.decompress(d2), d)
        self.assertEqual(self.req("GET", "/", If_None_Match=r.getheader("ETag"))[0].status, 304); self.assertEqual(self.req("GET", "/v/ma-vue")[1], d)
        for p in ("/../server.py", "/static/index.html", "/%2e%2e/server.py", "/v/../x"): self.assertEqual(self.req("GET", p)[0].status, 404)

    def test_settings_hide_secrets_and_report_field(self):
        self.assertEqual(self.req("POST", "/api/settings", {"unifi": {"url": "https://127.0.0.1:1", "key": "cle-tres-secrete"}})[0].status, 200)
        r, d = self.req("GET", "/api/settings"); self.assertNotIn(b"cle-tres", d); self.assertIs(json.loads(d)["conf"]["unifi"]["key"], True)
        self.assertEqual(self.js("POST", "/api/settings", {"refresh": {"ui": 0}}), (400, {"error": "invalid", "field": "refresh.ui"}))

    def test_stream_resume_and_sample(self):
        now = time.time(); self.app.store.add(ev(now, rule="<img src=x>"))
        i, m = self.msg(self.stream()); self.assertTrue(m["reset"]); self.assertEqual(m["rows"][0]["rule"], "<img src=x>")
        for k in ("status", "panels", "bins", "slow", "net"): self.assertIn(k, m)
        self.app.store.add(ev(now, p=1)); i, m = self.msg(self.stream(i))
        self.assertNotIn("reset", m); self.assertEqual([e["p"] for e in m["rows"]], [1])
        for k in range(200): self.app.store.add(ev(now, p=k + 2))
        i, m = self.msg(self.stream(i)); self.assertEqual(len(m["rows"]) + m["omitted"], 200); self.assertLess(len(m["rows"]), 100)
        self.assertTrue(self.msg(self.stream(i + 5000))[1]["reset"])

    def test_isp_has_the_same_shape_before_the_first_measure(self):
        """La page parcourt m.isp.w dès le premier envoi : au démarrage comme après l'arrêt de la source."""
        none = {"t": 0, "w": []}
        self.assertEqual(self.msg(self.stream())[1]["isp"], none)
        self.app.update({"unifi": {"enabled": True, "url": "https://127.0.0.1:1", "key": "k"}}, fetch={"unifi": lambda *a, **k: {}})
        with self.app.lock: self.app.isp = {"t": 1, "w": [{"id": "WAN"}]}
        self.app.update({"unifi": {"enabled": False}})
        self.app.cache_t = 0; self.assertEqual(self.msg(self.stream())[1]["isp"], none)

    def test_stream_sends_only_what_changed(self):
        self.app.slow(); r = self.stream(); self.msg(r); self.app.store.add(ev(time.time(), p=9)); _, m = self.msg(r)
        self.assertNotIn("net", m); self.assertNotIn("slow", m); self.assertIn("bins", m); self.assertLessEqual(len(m["bins"]), 4)

    def test_search_export_and_series(self):
        self.app.store.add(ev(time.time(), dom="a.example", rule="=cmd()")); self.app.store.flush(True); self.app.store.measure({"cpu": 12})
        self.assertEqual(self.js("GET", "/api/search?q=a.example&b=0")[1]["total"], 1); self.assertEqual(self.js("GET", "/api/search?q=a.example&b=1")[1]["total"], 0)
        r, d = self.req("GET", "/api/export.csv?q=a.example"); self.assertIn("attachment", r.getheader("Content-Disposition")); self.assertIn("'=cmd()", d.decode("utf-8-sig"))
        self.assertEqual(self.js("GET", "/api/series?k=cpu,mem&s=3600&n=60")[1]["cpu"]["points"][0][1], 12)
        self.assertEqual(self.req("GET", "/api/series?k=cpu&s=abc")[0].status, 400)
        self.assertEqual(self.js("GET", "/api/device?ip=192.168.1.2")[1]["dst"][0][0], "a.example")

    def test_usage_by_device(self):
        self.link(); self.app.update({"devices": {"aa:03": {"hidden": True}, "aa:02": {"type": "nas"}}})
        now = time.time(); self.app.store.volume_add([("aa:02", 3000, 1000), ("aa:03", 9, 9), ("aa:99", 1000, 0)])
        for d in ("a.youtube.com", "b.youtube.com", "netflix.com"): self.app.store.add(ev(now, src="192.168.1.2", dom=d))
        self.app.store.add(ev(now, src="192.168.1.3", dom="netflix.com")); self.app.store.flush(True)
        st, u = self.js("GET", "/api/usage?s=86400"); self.assertEqual(st, 200)
        self.assertEqual([(d["id"], d["rx"], d["tx"]) for d in u["devices"]], [("aa:02", 3000, 1000), ("aa:99", 1000, 0)]); self.assertEqual(u["total"], [4000, 1000])
        self.assertEqual((u["devices"][0]["ip"], u["devices"][0]["apps"]), ("192.168.1.2", ["youtube", "netflix"])); self.assertEqual([x[:2] for x in u["apps"]], [["youtube", 2], ["netflix", 1]])
        self.assertIsNone(u["traffic"]); self.assertTrue(u["since"]); self.assertEqual(sum(p[1] for p in u["series"]["points"]), 4000)
        c = {x["id"]: x for x in self.app.net()["clients"]}; self.assertEqual((c["aa:02"]["type"], c["aa:02"]["kind"], c["aa:03"]["type"]), ("nas", "manual", "tv"))
        d = self.js("GET", "/api/device?ip=192.168.1.2")[1]; self.assertEqual((d["vol"]["86400"], d["apps"][0][:2]), ([3000, 1000], ["youtube", 2]))
        self.assertEqual(self.js("GET", "/api/usage?s=5")[0], 400)

    def test_risk_and_column_filters(self):
        self.link(); now = time.time()
        self.app.store.add(ev(now, src="192.168.1.2", dom="a.example")); self.app.store.add(ev(now, src="203.0.113.5", dst="192.168.1.2", s="in", p=22)); self.app.store.flush(True)
        n = lambda q: self.js("GET", "/api/search?" + q)[1]["total"]
        name = next(c["name"] for c in self.app.net()["clients"] if c["ip"] == "192.168.1.2")
        self.assertEqual((n("risk=3"), n("risk=1"), n("risk=23")), (1, 1, 1))
        self.assertEqual((n("src=" + urllib.parse.quote(name)), n("dst=" + urllib.parse.quote(name)), n("dst=a.ex"), n("src=a.ex")), (1, 1, 1, 0))
        for bad in ("risk=4", "risk=x", "risk=1234"): self.assertEqual(self.req("GET", "/api/search?" + bad)[0].status, 400, bad)
        r, body = self.req("GET", "/api/export.csv?risk=3"); self.assertIn("risk", str(body)); self.assertIn("3admin", str(body))

    def test_security_summary(self):
        self.link(); now = time.time(); self.app.syslog.firewall = now
        self.app.store.add(ev(now, src="192.168.1.2", dst="203.0.113.5", p=23)); self.app.store.add(ev(now, src="203.0.113.5", dst="192.168.1.2", s="in", p=443, b=1, cc="DE")); self.app.store.flush(True)
        self.app.source("unifi").net["aps"] = [{"id": "aa:09", "name": "Borne", "update": True}]
        st, r = self.js("GET", "/api/audit"); self.assertEqual(st, 200, r)
        self.assertIn(("clear", "192.168.1.2"), [(x["k"], x.get("ip")) for x in r["find"]])
        self.assertEqual((r["doors"]["log"], r["doors"]["knocking"], r["geo"]), ("blocked", [["DE", 1]], None))
        self.assertIn(("update", ["Borne"]), [(x["k"], x.get("names")) for x in r["find"]])
        self.assertIsInstance(r["score"], int); self.assertEqual(r["hosts"]["192.168.1.2"]["name"], next(c["name"] for c in self.app.net()["clients"] if c["ip"] == "192.168.1.2"))

    def test_a_quiet_device_leaves_the_feeds_but_stays_in_the_lists(self):
        self.link(); self.app.update({"devices": {"aa:03": {"quiet": True}}}); now = time.time()
        self.app.store.add(ev(now, src="192.168.1.3", dom="b.example")); self.app.store.add(ev(now, src="192.168.1.2", dom="a.example")); self.app.store.flush(True)
        self.assertEqual((self.js("GET", "/api/search?")[1]["total"], self.js("GET", "/api/search?hidden=1")[1]["total"], self.js("GET", "/api/search?dev=192.168.1.3")[1]["total"]), (1, 2, 1))
        c = next(c for c in self.app.net()["clients"] if c["ip"] == "192.168.1.3"); self.assertEqual((c["hidden"], c["quiet"]), (False, True))

    def test_country_detail_and_destinations(self):
        self.link(); self.app.update({"devices": {"aa:03": {"hidden": True}}}); now = time.time()
        self.app.store.add(ev(now, src="192.168.1.2", dom="a.example", cc="DE")); self.app.store.add(ev(now, src="192.168.1.3", dom="b.example", cc="DE")); self.app.store.flush(True)
        st, r = self.js("GET", "/api/country?cc=de&s=3600"); self.assertEqual((st, r["out"], r["dst"]), (200, [1, 0], [["a.example", 1, 0]]))
        for bad in ("cc=D&s=3600", "cc=DE&s=7", "s=3600"): self.assertEqual(self.req("GET", "/api/country?" + bad)[0].status, 400, bad)
        self.app.store.country = lambda *a, **k: None; self.assertEqual(self.js("GET", "/api/country?cc=DE&s=3600")[0], 503)
        u = self.js("GET", "/api/usage?s=3600")[1]; self.assertEqual(u["dests"], [["a.example", 1, 0, 1, ""]]); self.assertTrue(u["counted"]["d"])
        self.app.store.add(ev(now, src="192.168.1.2", dom="www.youtube.com")); self.app.store.flush(True)
        self.assertIn(["www.youtube.com", 1, 0, 1, "youtube"], self.js("GET", "/api/usage?s=3600")[1]["dests"]); self.assertEqual(set(self.js("GET", "/api/usage?s=3600")[1]["counted"]), set("aycd"))

    def test_counters_become_volumes(self):
        self.link(); g = self.app.source("unifi"); c = g.net["clients"][0]
        c.update(rx=1000, tx=100, uptime=50); self.app.measured = None; self.app.watch()
        m = self.app.meter; m.at -= 10; m.last = {k: (t - 10, *v) for k, (t, *v) in m.last.items()}  # relevé précédent vieux de 10 s, comme en service
        c.update(rx=6000, tx=300, uptime=60); self.app.measured = None; self.app.watch(); self.app.watch()
        self.assertEqual(self.app.store.volumes(3600), {"aa:02": [5000, 200]})

    def test_volume_by_application_when_the_gateway_gives_it(self):
        self.link(); self.app.source("unifi").traffic = lambda a, b: {"aa:02": {"YouTube": 900, "Truc": 50, "": 5}, "aa:03": {"YouTube": 7}}
        self.app.update({"devices": {"aa:03": {"hidden": True}}}); t = self.js("GET", "/api/usage?s=3600")[1]["traffic"]
        self.assertEqual(t["apps"], [["youtube", "YouTube", 900, 1], ["", "Truc", 50, 1], ["", "", 5, 1]]); self.assertEqual(t["by"]["aa:02"][0], ["youtube", "YouTube", 900])

    def test_filters_of_the_side_panel(self):
        now = time.time(); self.app.store.add(ev(now, dom="www.youtube.com")); self.app.store.add(ev(now, dom="a.example")); self.app.store.flush(True)
        self.assertEqual(self.js("GET", "/api/search?app=youtube")[1]["total"], 1)
        self.assertEqual(self.js("GET", "/api/search?since=3600&app=youtube&cc=FR")[1]["total"], 0)
        for bad in ("app=nope", "type=x", "cc=fr1", "port=99999", "port=a", "since=5", "pr=%27"): self.assertEqual(self.req("GET", "/api/search?" + bad)[0].status, 400, bad)
        self.assertEqual(self.js("GET", "/api/boot")[1]["apps"]["youtube"][0], "YouTube")

    def link(self):
        self.app.update({"unifi": {"enabled": True, "url": "https://127.0.0.1:1", "key": "k"}}, fetch={"unifi": unifi}); time.sleep(.4)

    def test_direct_gateway_feeds_the_page(self):
        self.link(); self.app.update({"wans": {"WAN2": {"name": "Secours"}}, "devices": {"aa:02": {"name": "Mon PC"}, "aa:03": {"hidden": True}}})
        now = time.time(); self.app.store.add(ev(now, src="192.168.1.3", dst="203.0.113.77")); self.app.store.add(ev(now, w="eth1")); self.app.store.flush(True); time.sleep(1.1)
        _, m = self.msg(self.stream()); n = m["net"]
        self.assertEqual([(w["id"], w["name"]) for w in n["wans"]], [("WAN", "ISP 1"), ("WAN2", "Secours")]); self.assertEqual(n["ifaces"], {"eth6": "WAN", "eth1": "WAN2"})
        c = {x["ip"]: x for x in n["clients"]}; self.assertEqual((c["192.168.1.2"]["name"], c["192.168.1.3"]["hidden"]), ("Mon PC", True))
        self.assertNotIn("203.0.113.77", json.dumps(m["panels"])); self.assertIsNone(m["status"]["sources"]["unifi"]["error"])
        self.assertEqual(self.js("GET", "/api/search?wan=WAN2")[1]["total"], 1)
        self.assertEqual(self.js("GET", "/api/search?hidden=1")[1]["total"], 2); self.assertEqual(self.js("GET", "/api/search?")[1]["total"], 1)

    def test_isp_measured_every_second_with_history(self):
        self.app.update({"unifi": {"enabled": True, "url": "https://127.0.0.1:1", "key": "k"}, "refresh": {"isp": 1}}, fetch={"unifi": unifi}); r = self.stream()
        first, end = self.msg(r)[1], time.time() + 8; self.assertIn("isph", first)
        while time.time() < end:
            m = self.msg(r)[1]
            if "isp" in m and m["isp"]["w"]: break
        w = m["isp"]["w"]; self.assertEqual([(x["id"], x["down"], x["up"]) for x in w], [("WAN", 8.0, True), ("WAN2", None, True)]); self.assertNotIn("isph", m)
        h = self.msg(self.stream())[1]["isph"]; self.assertGreaterEqual(len(h), 1); self.assertEqual(h[0][1]["WAN"][:2], [8.0, 0])

    def test_country_of_every_address_and_inbound(self):
        with open(os.path.join(self.dir.name, "g.csv"), "w") as f: f.write("5.39.0.0,5.39.0.255,FR\n")
        self.app.set_geo(os.path.join(self.dir.name, "g.csv")); now = time.time()
        self.app.store.add(ev(now, s="in", b=1, src="5.39.0.7", dst="192.168.1.2")); self.app.store.add(ev(now, dst="5.39.0.9")); self.app.store.flush(True); self.app.slow()
        m = self.msg(self.stream())[1]
        self.assertEqual(m["panels"]["cc"], {"5.39.0.7": "FR", "5.39.0.9": "FR"}); self.assertEqual(m["slow"]["inbound"][0]["cc"], "FR"); self.assertIn("volume", m["slow"])

    def test_country_restriction_reaches_the_page_without_hammering_the_gateway(self):
        asked, answer = [], {"on": True, "allow": True, "in": True, "out": False, "countries": ["BE", "FR"]}
        def geo():
            asked.append(1)
            if isinstance(answer, Exception): raise answer
            return answer
        self.app.actions.region, self.app.limits_t = geo, 0; self.app.slow(); self.app.slow()
        self.assertEqual((self.app.slow_data["geo"], len(asked)), ({"allow": True, "countries": ["BE", "FR"]}, 1))
        self.app.limits_t = 0; answer = OSError("coupure"); self.app.slow(); self.app.slow()
        self.assertEqual((self.app.slow_data["geo"]["countries"], len(asked)), (["BE", "FR"], 2))      # la dernière valeur connue reste
        for off in ({"on": False}, {"in": False}):
            self.app.limits_t = 0; answer = {"on": True, "allow": True, "in": True, "out": True, "countries": ["FR"], **off}; self.app.slow()
            self.assertEqual(self.app.slow_data["geo"], {"allow": False, "countries": []})

    def test_audit_says_why_the_country_restriction_is_unknown(self):
        self.assertEqual((self.app.audit()["geo"], self.app.audit()["geo_why"]), (None, "off"))
        def geo(): raise OSError("coupure")
        self.app.actions.region = geo; self.assertEqual(self.app.audit()["geo_why"], "error")
        self.app.actions.region = lambda: {"on": False, "allow": True, "in": True, "out": True, "countries": []}; self.assertEqual(self.app.audit()["geo_why"], "")

    def test_country_file_only_on_request_and_checked(self):
        asked = []
        def get(url): asked.append(url); return gzip.compress(b"5.39.0.0,5.39.0.255,FR\n")
        self.app.download = get; self.assertFalse(self.app.geo.active)
        self.assertEqual(self.js("POST", "/api/geo", {}), (200, {"ok": True})); self.assertEqual(self.app.geo.get("5.39.0.4"), "FR"); self.assertIs(self.app.syslog.geo, self.app.geo)
        self.assertRegex(asked[0], r"^https://download\.db-ip\.com/free/dbip-country-lite-\d{4}-\d\d\.csv\.gz$")
        self.app.download = lambda u: b"<html>"; self.assertEqual(self.js("POST", "/api/geo", {})[1]["ok"], False); self.assertEqual(self.app.geo.get("5.39.0.4"), "FR")

    def test_nothing_configured_is_not_an_error(self):
        _, m = self.msg(self.stream()); self.assertEqual({k: v["on"] for k, v in m["status"]["sources"].items()}, {"unifi": False, "adguard": False, "ha": False})
        self.assertIsNone(m["net"]["gateway"]); self.assertEqual(m["status"]["alerts"], [])

    def test_lan_only_device_seen_outside(self):
        self.link(); self.app.update({"devices": {"aa:03": {"lan": True}}}); self.app.store.add(ev(time.time(), src="192.168.1.3")); self.app.store.flush(True)
        self.app.slow(); self.app.watch()
        a = self.js("GET", "/api/alerts")[1]["rows"]; self.assertEqual([(x["kind"], x["data"]["name"]) for x in a], [("lan_out", "TV")])

    def test_connection_test_reports_reason(self):
        s, d = self.js("POST", "/api/test", {"src": "unifi", "url": "https://127.0.0.1:1", "key": "x"}); self.assertEqual((s, d["ok"], d["error"]), (200, False, "unreachable"))
        self.assertEqual(self.js("POST", "/api/test", {"src": "autre"})[0], 400)
        self.app.update({"adguard": {"url": "http://127.0.0.1:1", "password": "secret"}})
        self.assertEqual(self.js("POST", "/api/test", {"src": "adguard", "url": "http://127.0.0.1:2", "user": "u"})[1]["error"], "secret")


if __name__ == "__main__":
    unittest.main()


SW = {"unifi": {"enabled": True, "url": "https://192.168.1.1", "key": "k"}}


class Identity(Web):
    """D'où vient le nom d'un appareil, ses notes et son image."""
    def prepare(self, path):
        c = Config(path); c.set_open()

    def client(self, **k):
        c = {"id": "aa:02", "ip": "192.168.1.2", "name": "", "host": "", "on": True, "rx": 0, "tx": 0, **k}
        base = {**self.app.raw_net()[0], "clients": [c]}
        with unittest.mock.patch.object(self.app, "raw_net", lambda: (base, True)): return self.app.net()["clients"][0]

    def test_own_name_then_gateway_then_dns_then_home_assistant(self):
        ha = unittest.mock.Mock(names={"192.168.1.2": "Capteur"}, net=None)
        self.app.dns.got["192.168.1.2"] = (0, "nas")
        self.app.run["ha"] = (None, ha, threading.Event())
        got = lambda **k: tuple(self.client(**k)[x] for x in ("name", "from"))
        self.assertEqual(got(name="Passerelle"), ("Passerelle", "ucg")); self.assertEqual(got(), ("nas", "dns"))
        self.app.dns.got.clear(); self.assertEqual(got(), ("Capteur", "ha"))
        self.app.conf.update({"devices": {"aa:02": {"name": "Bureau"}}}); self.assertEqual(got(name="Passerelle"), ("Bureau", "own"))

    def test_own_note_before_the_gateway_one(self):
        self.assertEqual(self.client(note="du routeur")["note"], "du routeur")
        self.app.conf.update({"devices": {"aa:02": {"note": "à moi\nligne 2"}}})
        c = self.client(note="du routeur"); self.assertEqual((c["note"], c["note_ucg"]), ("à moi\nligne 2", "du routeur"))

    def test_pictures(self):
        self.app.images.fetch = lambda p: b"\x89PNG\r\n\x1a\nx"
        r, d = self.req("GET", "/api/img/dev/12.png")
        self.assertEqual((r.status, r.getheader("Content-Type"), d[1:4]), (200, "image/png", b"PNG")); self.assertIn("max-age", r.getheader("Cache-Control"))
        for p in ("dev/x.png", "autre/1.png", "dev/1", "dev/..%2f1.png"): self.assertEqual(self.req("GET", "/api/img/" + p)[0].status, 404, p)
        self.app.conf.update({"unifi": {"images": False}}); self.assertEqual(self.req("GET", "/api/img/dev/12.png")[0].status, 404)

    def test_wifi_history_can_be_read(self):
        self.app.store.measure({"apu:aa:bb:cc:dd:ee:01:5": 40})
        d = self.js("GET", "/api/series?k=apu:aa:bb:cc:dd:ee:01:5,apn:x,apu:aa&s=3600&n=10")[1]
        self.assertEqual(list(d), ["apu:aa:bb:cc:dd:ee:01:5"]); self.assertEqual(d["apu:aa:bb:cc:dd:ee:01:5"]["points"][0][1], 40)


class Topology(Web):
    def prepare(self, path):
        c = Config(path); c.set_open()

    def until(self, f, s=6):
        end = time.time() + s
        while time.time() < end:
            if f(): return True
            time.sleep(.05)
        return False

    def part(self, k): self.app.cache_t = 0; return json.loads(self.app.parts()[k][1])

    def fake(self, **k):
        f = Fake(data(), **k); self.addCleanup(f.s.close)
        return f

    def entry(self, f, **k): return {"name": "Baie", "host": "127.0.0.1", "port": f.port, "version": "2c", "community": "lecture", **k}

    def test_tree_reaches_the_page(self):
        self.app.update(SW, {"unifi": unifi})
        self.assertTrue(self.until(lambda: any(n["k"] == "gw" for n in self.part("topo")["nodes"])))
        self.assertEqual({"PC", "TV"} - {n["name"] for n in self.part("topo")["nodes"]}, set())
        self.js("POST", "/api/settings", {"topo": {"nodes": {"aa:01": {"name": "Box", "x": 10, "y": 20}}}})
        gw = next(n for n in self.part("topo")["nodes"] if n["k"] == "gw")
        self.assertEqual((gw["name"], gw["x"], gw["y"]), ("Box", 10, 20))

    def test_switch_read_then_removed(self):
        s, d = self.js("POST", "/api/settings", {"switches": {"baie": self.entry(self.fake())}})
        self.assertEqual(s, 200); self.assertNotIn("lecture", json.dumps(d))
        self.assertTrue(self.until(lambda: any(n["k"] == "sw" and n.get("ports") for n in self.part("topo")["nodes"])))
        self.assertEqual(self.part("status")["switches"]["baie"]["error"], None)
        stop = self.app.run["switch:baie"][2]
        self.js("POST", "/api/settings", {"switches": {"baie": None}})
        self.assertTrue(stop.is_set()); self.assertNotIn("switch:baie", self.app.run); self.assertEqual(self.part("status")["switches"], {})

    def test_silent_switch_is_said(self):
        self.js("POST", "/api/settings", {"switches": {"baie": self.entry(self.fake(), community="autre")}})
        self.assertTrue(self.until(lambda: self.part("status")["switches"]["baie"]["error"] == "silent", 12))

    def test_try_a_switch(self):
        f = self.fake(); t = lambda **k: self.js("POST", "/api/test", {"src": "switch", **k})[1]
        r = t(**self.entry(f)); self.assertTrue(r["ok"]); self.assertEqual((r["info"]["name"], r["info"]["ports"]), ("baie", 2))
        self.assertEqual(self.app.conf["switches"], {})
        self.js("POST", "/api/settings", {"switches": {"baie": self.entry(f)}})
        same = {"id": "baie", "host": "127.0.0.1", "port": f.port}
        self.assertTrue(t(**same)["ok"])
        self.assertEqual(t(**{**same, "host": "127.0.0.2"}), {"ok": False, "error": "secret"})
        self.assertEqual(t(host="", version="2c"), {"ok": False, "error": "missing"})
        self.assertEqual(self.js("POST", "/api/test", {"src": "switch", "host": "a b/c"})[0], 400)

    def page(self):
        from tests.test_webswitch import ev2, http
        site = ev2(); s = http(site); self.addCleanup(s.server_close); self.addCleanup(s.shutdown)
        return site, {"name": "Bureau", "host": "127.0.0.1", "port": s.server_port, "version": "web", "password": "secret"}

    def test_try_a_switch_without_snmp(self):
        site, e = self.page(); t = lambda **k: self.js("POST", "/api/test", {"src": "switch", **e, **k})[1]
        r = t(); self.assertTrue(r["ok"], r)
        self.assertEqual((r["info"]["name"], r["info"]["model"], r["info"]["ports"], r["info"]["fdb"]), ("baie", "NETGEAR GS105Ev2", 2, 0))
        self.assertEqual(site.seen[-1], ("GET", "/logout.cgi"))
        self.assertEqual(t(password="faux"), {"ok": False, "error": "auth"})
        self.assertEqual(t(password=""), {"ok": False, "error": "missing"})

    def test_a_kept_password_is_not_sent_in_clear_unasked(self):
        self.js("POST", "/api/settings", {"switches": {"baie": {"host": "127.0.0.1", "port": 9, "version": "3", "user": "u", "password": "secret"}}})
        self.assertEqual(self.js("POST", "/api/test", {"src": "switch", "id": "baie", "version": "web"})[1], {"ok": False, "error": "secret"})

    def test_a_switch_without_snmp_is_followed(self):
        site, e = self.page()
        self.js("POST", "/api/settings", {"switches": {"bureau": e}})
        self.assertTrue(self.until(lambda: self.part("status")["switches"].get("bureau", {}).get("on")))
        find = {x["k"]: x for x in self.js("GET", "/api/audit")[1]["find"]}
        self.assertNotIn("community", find); self.assertIn("Bureau", find["plain"]["names"])
        self.assertTrue(self.until(lambda: any(n["name"] == "Bureau" for n in self.part("topo")["nodes"])))
        self.js("POST", "/api/settings", {"switches": {"bureau": None}})
        self.assertTrue(self.until(lambda: site.seen[-1:] == [("GET", "/logout.cgi")]))

    def test_a_tool_runs_on_request_only(self):
        self.assertEqual(self.js("GET", "/api/tool")[1]["on"], False)
        gate = threading.Event()
        def ping(ip, halt, o):
            yield {"n": 1, "ms": 1.5, "error": ""}
            gate.wait(5)
        self.app.tools.kinds = {**self.app.tools.kinds, "ping": ping}
        r = self.js("POST", "/api/tool", {"kind": "rm", "target": "192.0.2.1"})
        self.assertEqual((r[0], r[1]["error"], r[1]["field"]), (400, "invalid", "kind"))
        self.assertEqual(self.js("POST", "/api/tool", {"kind": "ping", "target": "a b"})[1]["field"], "target")
        self.assertEqual(self.js("POST", "/api/tool", {"kind": "ping", "target": "192.0.2.1"}), (200, {"ok": True}))
        self.assertTrue(self.until(lambda: self.js("GET", "/api/tool")[1]["rows"]))
        self.assertEqual(self.js("POST", "/api/tool", {"kind": "ping", "target": "192.0.2.1"}), (409, {"error": "busy"}))
        self.assertEqual(self.js("POST", "/api/tool", {"stop": True})[0], 200)
        gate.set()
        self.assertTrue(self.until(lambda: not self.js("GET", "/api/tool")[1]["on"]))

    def test_a_tool_avoids_the_decoys(self):
        self.app.honeypots = lambda: (["192.168.9.7"], "")
        self.assertEqual(self.js("POST", "/api/tool", {"kind": "ports", "target": "192.168.9.7", "ports": "80"}), (409, {"error": "honeypot"}))
        self.app.honeypots = lambda: ([], "timeout")
        self.assertEqual(self.js("POST", "/api/tool", {"kind": "ports", "target": "192.168.9.8", "ports": "80"}), (409, {"error": "honeypot_unknown"}))

    def test_speed_between_the_browser_and_the_server(self):
        self.app.speed = 0.3
        r, d = self.req("GET", "/api/speed")
        self.assertEqual((r.status, r.getheader("Content-Encoding"), r.getheader("Cache-Control")), (200, None, "no-store"))
        self.assertGreater(len(d), 65536)
        def up(n, size=None, **h):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            c.request("POST", "/api/speed", b"x" * n, {"X-NetStat": "1", **({"Content-Length": str(size)} if size else {}), **h})
            r = c.getresponse(); s = r.status, json.loads(r.read()); c.close()
            return s
        s, d = up(3_000_000)
        self.assertEqual((s, d["bytes"]), (200, 3_000_000)); self.assertGreater(d["secs"], 0)
        self.assertEqual(up(10, 10 ** 10)[0], 413)
        self.assertEqual(up(10, **{"X-NetStat": "0"})[0], 403)
        self.assertEqual(up(10, Origin="http://ailleurs.example")[0], 403)

    def test_one_speed_test_at_a_time(self):
        self.app.speeding.acquire()
        self.addCleanup(self.app.speeding.release)
        self.assertEqual(self.js("GET", "/api/speed"), (409, {"error": "busy"}))

    def test_search_on_request_only(self):
        self.assertEqual(self.js("GET", "/api/scan")[1]["on"], False)
        self.app.scan.probe = lambda ip: {"ip": ip, "mac": "", "brand": "", "snmp": False, "ports": []} if ip.endswith(".2") else None
        self.app.scan.rate = 1000
        self.assertEqual(self.js("POST", "/api/scan", {"net": "8.8.8.0/24"})[0], 400)
        self.assertEqual(self.js("POST", "/api/scan", {"net": 5})[0], 400)
        self.assertEqual(self.js("POST", "/api/scan", {"net": "192.168.9.0/29"})[0], 200)
        self.assertTrue(self.until(lambda: not self.js("GET", "/api/scan")[1]["on"]))
        self.assertEqual([x["ip"] for x in self.js("GET", "/api/scan")[1]["found"]], ["192.168.9.2"])
        self.assertEqual(self.js("POST", "/api/scan", {"stop": True})[0], 200)


class Modules(Topology):
    """Surveillance et modules facultatifs."""
    def web(self, f):
        w = mods.Web(f); self.addCleanup(w.close); return w

    def kuma(self): return self.web(lambda m, p, h, b: (200, mods.METRICS, []))

    def test_nothing_shows_when_everything_is_off(self):
        self.assertEqual(self.app.status()["modules"], {})
        self.assertEqual(self.js("GET", "/api/modules"), (200, {}))
        self.assertEqual(self.js("GET", "/api/monitors"), (200, {"rows": [], "troubles": []}))

    def test_npm_certificates_carry_their_lifetime(self):
        now = time.time()
        h = lambda i, start: {"id": i, "domains": ["site.example"], "on": True, "cert": {"start": start, "end": now + 3 * 86400 + 60}}
        self.app.source = lambda n: type("R", (), {"net": {"hosts": [h(1, now - 3 * 86400 + 60), h(2, None)]}})
        a, b = self.app._certs()
        self.assertEqual((a["days"], a["life"], b["days"], b["life"]), (3, 6, 3, None))
        self.app.source = lambda n: type("R", (), {"net": {"hosts": [], "redirects": [h(1, None)], "streams": [{**h(4, None), "domains": [], "port": 853}, {**h(5, None), "on": False}]}})
        self.assertEqual([(c["id"], c["name"]) for c in self.app._certs()], [("npm:redirects:1", "site.example"), ("npm:streams:4", ":853")])

    def test_a_module_is_read_then_disappears_when_turned_off(self):
        s, r = self.js("POST", "/api/settings", {"kuma": {"enabled": True, "url": self.kuma().url, "key": "uk1_essai"}})
        self.assertEqual((s, r["conf"]["kuma"]["key"]), (200, True))
        self.assertTrue(self.until(lambda: self.js("GET", "/api/modules")[1].get("kuma", {}).get("net")))
        m = self.js("GET", "/api/modules")[1]["kuma"]
        self.assertIsNone(m["error"]); self.assertEqual(m["net"]["monitors"][0]["id"], "1"); self.assertIn("kuma", self.app.status()["modules"])
        self.js("POST", "/api/settings", {"kuma": {"enabled": False}})
        self.assertEqual(self.js("GET", "/api/modules")[1], {})

    def test_outages_are_off_then_follow_the_services_seen(self):
        asked = []
        def fetch(url):
            asked.append(url)
            return {"status": {"indicator": "critical", "description": "x"}, "incidents": []}
        self.app.fetch["outages"] = fetch
        self.assertFalse(self.js("GET", "/api/settings")[1]["conf"]["outages"]["enabled"])
        s, r = self.js("POST", "/api/settings", {"outages": {"enabled": True, "apps": {"github": {"show": "always"}}, "pages": {"a": {"name": "Moi", "url": "https://etat.example"}}}})
        self.assertEqual(s, 200)
        self.assertTrue(self.until(lambda: self.js("GET", "/api/modules")[1].get("outages", {}).get("net")))
        m = self.js("GET", "/api/modules")[1]["outages"]
        self.assertEqual((m["error"], sorted(x["id"] for x in m["net"]["rows"])), (None, ["github", "page:a"]))
        self.assertEqual(sorted(asked), ["https://etat.example", "https://www.githubstatus.com"])
        self.app.watch()
        self.assertEqual(sorted(x["dev"] for x in self.app.alerts.active() if x["kind"] == "outage"), ["github", "page:a"])
        self.assertEqual(self.js("POST", "/api/settings", {"outages": {"apps": {"github": {"show": "parfois"}}}})[0], 400)
        self.js("POST", "/api/settings", {"outages": {"enabled": False}})
        self.assertNotIn("outages", self.js("GET", "/api/modules")[1])

    def test_reputation_lists_from_the_switch_to_the_finding(self):
        from tests.test_intel import C2, BADNET, dro, feo, tf, uh
        asked = []
        def fetch(name, key):
            asked.append((name, key))
            return {"feodo": feo(C2), "drop4": dro(BADNET), "drop6": dro("2a0e:1234::/32"), "urlhaus": uh("evil.example"), "threatfox": tf(("bad.example", "domain", 100))}[name]
        self.app.fetch["intel"] = fetch
        self.assertEqual(self.js("GET", "/api/settings")[1]["conf"]["intel"], {"enabled": False, "key": False, "ok": []})
        self.assertFalse(self.js("GET", "/api/threats")[1]["on"])
        s, r = self.js("POST", "/api/settings", {"intel": {"enabled": True, "key": "secret-abuse"}})
        self.assertEqual((s, r["conf"]["intel"]["key"]), (200, True))
        self.assertTrue(self.until(lambda: self.js("GET", "/api/modules")[1].get("intel", {}).get("net")))
        self.assertEqual(sorted({n for n, _ in asked}), ["drop4", "drop6", "feodo", "threatfox", "urlhaus"])
        self.assertNotIn("secret-abuse", json.dumps(self.js("GET", "/api/modules")[1]))
        ev = lambda dst: {"k": "fw", "src": "192.168.1.50", "dst": dst, "p": 443, "s": "out", "b": 0, "x": "", "sp": 50000, "dom": "", "cc": ""}
        self.app.threats.add(ev(C2)); self.app.watch()
        t = self.js("GET", "/api/threats")[1]
        self.assertEqual([(x["kind"], x["data"]["dst"]) for x in t["rows"] if x["src"] == "192.168.1.50"], [("c2", C2)]); self.assertTrue(t["on"])
        # destination admise : plus rien pour elle, et les listes ne sont pas redemandées
        n, run = len(asked), self.app.run["intel"][1]
        self.assertEqual(self.js("POST", "/api/settings", {"intel": {"ok": ["1.10.16.9"]}})[0], 200); self.app.watch()
        self.app.threats.add({**ev("1.10.16.9"), "src": "192.168.1.51"}); self.app.watch()
        t = self.js("GET", "/api/threats")[1]
        self.assertEqual(([x for x in t["rows"] if x["src"] == "192.168.1.51"], t["ok"]), ([], ["1.10.16.9"])); self.assertIs(self.app.run["intel"][1], run); self.assertEqual(len(asked), n)
        self.assertEqual(self.js("POST", "/api/settings", {"intel": {"ok": ["pas un nom"]}})[0], 400)
        self.js("POST", "/api/settings", {"intel": {"enabled": False}})
        self.assertIsNone(self.app.threats.intel); self.assertNotIn("intel", self.js("GET", "/api/modules")[1])

    def test_habits_receive_the_addresses_of_known_devices(self):
        got = []
        self.app.threats.habits = type("H", (), {"check": lambda s, ids: got.append(ids)})()
        self.app.net = lambda: {"clients": [{"id": "a", "ip": "192.168.1.5"}, {"id": "b", "ip": ""}]}
        self.app.habits_check(); self.assertEqual(got, [{"a": "192.168.1.5"}])

    def pve(self, token):
        """Un serveur Proxmox factice ; tous utilisent les mêmes numéros de machines."""
        def f(m, p, h, b):
            if token not in h.get("Authorization", ""):
                return 401, {}, []
            return 200, {"data": mods.RES if p.endswith("/cluster/resources") else []}, []
        return self.web(f)

    def test_several_proxmox_servers_live_side_by_side(self):
        a, b = self.pve("un"), self.pve("deux")
        s, r = self.js("POST", "/api/settings", {"proxmox": {"a": {"name": "Salon", "url": a.url, "token": "x@pam!n=un"}, "b": {"url": b.url, "token": "x@pam!n=faux"}}})
        self.assertEqual((s, r["conf"]["proxmox"]["a"]["token"]), (200, True))
        seen = lambda: self.js("GET", "/api/modules")[1].get("proxmox", {})
        self.assertTrue(self.until(lambda: seen()["a"]["last"] and seen()["b"]["error"]))
        m = seen()
        self.assertEqual((m["a"]["name"], m["a"]["error"], bool(m["a"]["net"]["guests"])), ("Salon", None, True))
        self.assertEqual((m["b"]["name"], m["b"]["error"]), ("127.0.0.1", "auth"))
        self.assertEqual(sorted(self.app.status()["modules"]["proxmox"]), ["a", "b"])
        self.js("POST", "/api/settings", {"proxmox": {"b": None}})
        self.assertEqual(list(seen()), ["a"])
        self.js("POST", "/api/settings", {"proxmox": {"a": {"enabled": False}}})
        self.assertEqual(self.js("GET", "/api/modules")[1], {})

    def test_a_computer_is_read_without_any_secret(self):
        u = self.web(lambda m, p, h, b: (200, 'windows_os_info{product="Windows 11 Pro",version="10.0.26200"} 1\nwindows_cpu_logical_processor 8\n', []) if p == "/metrics" else (404, {}, [])).url
        r = self.js("POST", "/api/test", {"src": "machines", "url": u})[1]
        self.assertEqual((r["ok"], r["info"]), (True, {"os": "Windows 11 Pro", "host": ""}))
        self.assertEqual(self.js("POST", "/api/test", {"src": "machines", "url": ""})[1]["error"], "missing")
        self.assertEqual(self.js("POST", "/api/settings", {"machines": {"pc": {"name": "Bureau", "url": u}}})[0], 200)
        seen = lambda: self.js("GET", "/api/modules")[1].get("machines", {})
        self.assertTrue(self.until(lambda: seen().get("pc", {}).get("net")))
        self.assertEqual((seen()["pc"]["name"], seen()["pc"]["host"], seen()["pc"]["net"]["cores"]), ("Bureau", "127.0.0.1", 8))
        self.assertEqual(self.js("POST", "/api/trust", {"src": "machines:pc"})[0], 200)
        self.assertEqual(self.js("POST", "/api/trust", {"src": "machines"})[0], 400)
        self.assertEqual(self.js("POST", "/api/trust", {"src": "machines:zz"})[0], 400)

    def test_a_computer_that_is_switched_off_is_not_a_failing_source(self):
        self.app.conf.update({"machines": {"pc": {"name": "Bureau", "url": "http://127.0.0.1:9"}}})
        self.app.reload()
        self.assertTrue(self.until(lambda: self.app.status()["modules"]["machines"]["pc"]["error"]))
        got = {}
        self.app.alerts.check = got.update
        self.app.watch()
        self.assertNotIn("Bureau", got["sources"])

    def test_renaming_a_server_does_not_restart_it(self):
        self.app.conf.update({"proxmox": {"a": {"url": self.pve("un").url, "token": "un"}}})
        self.app.reload()
        before = self.app.run["proxmox:a"][1]
        self.app.update({"proxmox": {"a": {"name": "Cave"}}})
        self.assertIs(self.app.run["proxmox:a"][1], before)
        self.assertEqual(self.js("POST", "/api/trust", {"src": "proxmox:a"})[0], 200)
        self.assertIsNot(self.app.run["proxmox:a"][1], before)
        self.assertEqual(self.js("POST", "/api/trust", {"src": "proxmox:zz"})[0], 400)

    def test_trying_a_proxmox_server(self):
        u = self.pve("un").url
        self.assertTrue(self.js("POST", "/api/test", {"src": "proxmox", "url": u, "token": "un"})[1]["ok"])
        self.assertEqual(self.js("POST", "/api/test", {"src": "proxmox", "url": u})[1]["error"], "missing")
        self.app.conf.update({"proxmox": {"a": {"url": u, "token": "un"}}})
        self.assertTrue(self.js("POST", "/api/test", {"src": "proxmox", "id": "a", "url": u})[1]["ok"])
        self.assertEqual(self.js("POST", "/api/test", {"src": "proxmox", "id": "a", "url": self.pve("un").url})[1]["error"], "secret")

    def test_trying_a_module_saves_nothing(self):
        u = self.kuma().url
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u})[1]["error"], "missing")
        self.assertEqual(self.js("POST", "/api/test", {"src": "npm", "url": u, "password": "x"})[1]["error"], "missing")
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u, "key": "uk1_essai"})[1], {"ok": True, "error": None, "info": {"monitors": 3}})
        self.assertEqual(self.app.conf["kuma"]["url"], "")

    def test_a_kuma_status_page_is_enough_and_its_address_can_be_pasted(self):
        u = self.web(lambda m, p, h, b: (200, mods.TestKuma.PAGE if p == "/api/status-page/maison" else mods.TestKuma.BEATS, []) if "/maison" in p else (404, {}, [])).url
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u, "page": u + "/status/Maison"})[1], {"ok": True, "error": None, "info": {"monitors": 2, "groups": 2, "page": None}})
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u, "page": "ailleurs"})[1]["error"], "nopage")
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u, "page": "a b"})[0], 400)
        s, r = self.js("POST", "/api/settings", {"kuma": {"url": u, "page": u + "/status/maison/"}})
        self.assertEqual((s, r["conf"]["kuma"]["page"]), (200, "maison"))

    def test_the_saved_secret_never_goes_to_another_address(self):
        self.app.conf.update({"npm": {"url": "http://192.0.2.1:81", "user": "a", "password": "b"}})
        self.assertEqual(self.js("POST", "/api/test", {"src": "npm", "url": self.kuma().url})[1]["error"], "secret")

    def test_a_monitor_runs_and_alerts(self):
        w = self.web(lambda m, p, h, b: (503, "", []))
        s, _ = self.js("POST", "/api/settings", {"monitors": {"a": {"name": "Site", "kind": "http", "target": w.url, "retries": 0}}})
        self.assertEqual(s, 200)
        self.assertTrue(self.until(lambda: self.js("GET", "/api/monitors")[1]["rows"][0]["state"] == "down"))
        self.app.watch()
        self.assertEqual([(a["kind"], a["data"]["name"]) for a in self.app.status()["alerts"]], [("mon_down", "Site")])
        s, d = self.js("GET", "/api/monitor?id=a&h=24")
        self.assertEqual((s, d["incidents"][0]["why"]), (200, "http:503"))
        self.assertEqual(self.js("GET", "/api/monitor?id=zz")[0], 404)

    def test_trying_a_monitor_saves_nothing(self):
        w = self.web(lambda m, p, h, b: (200, "bonjour", []))
        r = self.js("POST", "/api/test", {"src": "monitor", "kind": "http", "target": w.url})[1]
        self.assertTrue(r["ok"]); self.assertGreaterEqual(r["info"]["ms"], 0); self.assertEqual(self.app.conf["monitors"], {})
        self.assertEqual(self.js("POST", "/api/test", {"src": "monitor", "kind": "http", "target": w.url, "expect": "bonsoir"})[1]["error"], "text")
        self.assertEqual(self.js("POST", "/api/test", {"src": "monitor", "kind": "ping", "target": ""})[1]["error"], "missing")
        self.assertEqual(self.js("POST", "/api/test", {"src": "monitor", "kind": "ping", "target": "a b"})[0], 400)
