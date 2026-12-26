import gzip, http.client, json, os, tempfile, threading, time, unittest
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
        for p in ("/api/stream", "/api/search?q=a", "/api/settings", "/api/export.csv", "/api/series?k=cpu", "/api/alerts", "/api/hours", "/api/device?ip=192.168.1.2"):
            self.assertEqual(self.req("GET", p)[0].status, 401, p)
            self.assertEqual(self.req("GET", p, Cookie="netstat=9999999999.a.b")[0].status, 401)
        for p in ("/api/settings", "/api/test", "/api/access", "/api/trust"): self.assertEqual(self.req("POST", p, {})[0].status, 401, p)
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
        self.assertEqual(self.js("GET", "/api/monitors"), (200, {"rows": []}))

    def test_npm_certificates_carry_their_lifetime(self):
        now = time.time()
        h = lambda i, start: {"id": i, "domains": ["site.example"], "on": True, "cert": {"start": start, "end": now + 3 * 86400 + 60}}
        self.app.source = lambda n: type("R", (), {"net": {"hosts": [h(1, now - 3 * 86400 + 60), h(2, None)]}})
        a, b = self.app._certs()
        self.assertEqual((a["days"], a["life"], b["days"], b["life"]), (3, 6, 3, None))

    def test_a_module_is_read_then_disappears_when_turned_off(self):
        s, r = self.js("POST", "/api/settings", {"kuma": {"enabled": True, "url": self.kuma().url, "key": "uk1_essai"}})
        self.assertEqual((s, r["conf"]["kuma"]["key"]), (200, True))
        self.assertTrue(self.until(lambda: self.js("GET", "/api/modules")[1].get("kuma", {}).get("net")))
        m = self.js("GET", "/api/modules")[1]["kuma"]
        self.assertIsNone(m["error"]); self.assertEqual(m["net"]["monitors"][0]["id"], "1"); self.assertIn("kuma", self.app.status()["modules"])
        self.js("POST", "/api/settings", {"kuma": {"enabled": False}})
        self.assertEqual(self.js("GET", "/api/modules")[1], {})

    def test_trying_a_module_saves_nothing(self):
        u = self.kuma().url
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u})[1]["error"], "missing")
        self.assertEqual(self.js("POST", "/api/test", {"src": "npm", "url": u, "password": "x"})[1]["error"], "missing")
        self.assertEqual(self.js("POST", "/api/test", {"src": "kuma", "url": u, "key": "uk1_essai"})[1], {"ok": True, "error": None, "info": {"monitors": 3}})
        self.assertEqual(self.app.conf["kuma"]["url"], "")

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
