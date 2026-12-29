import os, shutil, socket, socketserver, ssl, struct, subprocess, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from app.config import Bad, Config
from app.modules import monitor
from app.modules.monitor import Monitors, probe, validity
from app.store import Store


def fiche(**k):
    return dict({"name": "S", "kind": "tcp", "target": "127.0.0.1", "port": 0, "every": 60, "timeout": 2, "retries": 1,
                 "on": True, "pause": False, "dev": "", "expect": ""}, **k)


class Settings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.c = Config(os.path.join(self.dir.name, "c.json"))

    def tearDown(self):
        self.dir.cleanup()

    def test_modules_are_off_by_default_and_their_secrets_never_come_out(self):
        for k in ("kuma", "npm"):
            self.assertFalse(self.c[k]["enabled"])
        self.assertEqual(self.c["proxmox"], {})
        self.c.update({"kuma": {"url": "http://k.test", "key": "uk1_x"}, "proxmox": {"pve": {"url": "https://p.test:8006", "token": "a@b!c=d"}},
                       "npm": {"url": "http://n.test:81", "user": "u", "password": "p"}})
        p = self.c.public()
        self.assertEqual((p["kuma"]["key"], p["proxmox"]["pve"]["token"], p["npm"]["password"]), (True, True, True))

    def test_a_module_secret_never_follows_a_new_address(self):
        self.c.update({"npm": {"url": "http://n.test:81", "user": "u", "password": "p"}})
        with self.assertRaises(Bad):
            self.c.update({"npm": {"url": "http://other.test"}})
        self.c.update({"npm": {"url": "http://other.test", "password": "q"}})

    def test_a_new_monitor_is_complete_and_can_be_removed(self):
        self.c.update({"monitors": {"web": {"name": "Web", "kind": "http", "target": "https://intranet.test/etat"}}})
        m = self.c["monitors"]["web"]
        self.assertEqual((m["every"], m["timeout"], m["retries"], m["on"], m["pause"]), (60, 5, 2, True, False))
        self.c.update({"monitors": {"web": None}})
        self.assertEqual(self.c["monitors"], {})

    def test_a_target_with_a_password_or_blank_is_refused(self):
        for t in ("http://u:p@site.test/", "a b", "x\n", "<b>", "http://", "ftp://x.test"):
            with self.subTest(t), self.assertRaises(Bad):
                self.c.update({"monitors": {"w": {"kind": "http", "target": t}}})


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/loop":
            self.send_response(302); self.send_header("Location", "/loop"); self.end_headers(); return
        if self.path == "/go":
            self.send_response(302); self.send_header("Location", "/ok"); self.end_headers(); return
        self.send_response(500 if self.path == "/bad" else 200); self.end_headers()
        self.wfile.write("Service prêt".encode())

    def log_message(self, *a): pass


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        q, s = self.request
        code = 3 if b"\x06absent" in q else 0
        s.sendto(q[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, 0 if code else 1, 0, 0) + q[12:], self.client_address)


class Probes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        cls.dns = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Dns)
        for s in (cls.web, cls.dns):
            threading.Thread(target=s.serve_forever, args=(.05,), daemon=True).start()
        cls.port, cls.udp = cls.web.server_address[1], cls.dns.server_address[1]

    @classmethod
    def tearDownClass(cls):
        for s in (cls.web, cls.dns):
            s.shutdown(); s.server_close()

    def http(self, path, **k):
        return probe(fiche(kind="http", target=f"http://127.0.0.1:{self.port}{path}", **k))

    def test_tcp(self):
        ok, ms, why, _ = probe(fiche(port=self.port))
        self.assertTrue(ok); self.assertGreaterEqual(ms, 0); self.assertEqual(why, "")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); free = s.getsockname()[1]
        r = probe(fiche(port=free, timeout=1))
        self.assertIs(r[0], False); self.assertIn(r[2], ("refused", "timeout"))

    def test_http_follows_a_redirect_and_reports_the_status(self):
        self.assertTrue(self.http("/go")[0])
        self.assertEqual(self.http("/bad")[::2], (False, "http:500"))
        self.assertEqual(self.http("/loop")[::2], (False, "redirect"))

    def test_http_expected_text(self):
        self.assertTrue(self.http("/ok", expect="prêt")[0])
        self.assertEqual(self.http("/ok", expect="absent")[::2], (False, "text"))

    def test_dns(self):
        self.assertTrue(probe(fiche(kind="dns", port=self.udp, expect="nas.test"))[0])
        self.assertEqual(probe(fiche(kind="dns", port=self.udp, expect="absent.test"))[::2], (False, "answer"))

    def test_nothing_to_probe_is_unknown(self):
        self.assertEqual(probe(fiche(target=""))[::2], (None, "target"))

    def test_unknown_name(self):
        self.assertEqual(probe(fiche(target="nulle-part.invalid", port=80))[::2], (False, "dns"))

    def test_ping_without_the_right_is_unknown_not_down(self):
        def no(*a): raise PermissionError(1, "no")
        old, monitor.open_ping = monitor.open_ping, no
        try:
            self.assertEqual(probe(fiche(kind="ping"))[::2], (None, "ping_denied"))
        finally:
            monitor.open_ping = old

    def test_ping_reply_is_matched_by_its_content(self):
        good = b"\0\0" + b"\0\0" + struct.pack(">HH", 9, 1) + b"jeton"
        ip = b"\x45" + b"\0" * 19
        self.assertTrue(monitor.is_reply(good, 1, b"jeton", False))
        self.assertTrue(monitor.is_reply(ip + good, 1, b"jeton", False))
        self.assertFalse(monitor.is_reply(good, 2, b"jeton", False))
        self.assertFalse(monitor.is_reply(b"\x08" + good[1:], 1, b"jeton", False))
        self.assertFalse(monitor.is_reply(b"", 1, b"jeton", False))


@unittest.skipUnless(shutil.which("openssl"), "openssl absent")
class Certificate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.crt, cls.key = os.path.join(cls.dir.name, "c.pem"), os.path.join(cls.dir.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "20", "-keyout", cls.key, "-out", cls.crt,
                        "-subj", "//CN=demo.test" if os.name == "nt" else "/CN=demo.test"], check=True, capture_output=True,
                       env={**os.environ, "MSYS_NO_PATHCONV": "1"})
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cls.crt, cls.key)
        cls.srv.socket = ctx.wrap_socket(cls.srv.socket, server_side=True)
        threading.Thread(target=cls.srv.serve_forever, args=(.05,), daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close(); cls.dir.cleanup()

    def test_days_left_even_when_self_signed(self):
        ok, _, why, (days, life) = probe(fiche(kind="cert", port=self.port))
        self.assertTrue(ok, why); self.assertIn(days, (19, 20)); self.assertAlmostEqual(life, 20, 1)
        self.assertIn(probe(fiche(kind="http", target=f"https://127.0.0.1:{self.port}/ok"))[3][0], (19, 20))

    def test_the_lifetime_reaches_the_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(os.path.join(d, "t.db"))
            m = Monitors(store, {"monitors": {"a": fiche(kind="cert", port=self.port)}}, clock=time.time)
            m.start()
            end = time.time() + 5
            while not m.certs() and time.time() < end:
                time.sleep(.05)
            got = m.certs()
            m.close(); store.close()
            self.assertAlmostEqual(got[0]["life"], 20, 1)

    def test_expired_is_down(self):
        old, monitor.now = monitor.now, lambda: time.time() + 30 * 86400
        try:
            self.assertEqual(probe(fiche(kind="cert", port=self.port))[::2], (False, "cert_end"))
        finally:
            monitor.now = old

    def test_unreadable_certificate(self):
        self.assertIsNone(validity(b"\x30\x03abc")); self.assertIsNone(validity(b""))


class Loop(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.now = 1_800_000_000.0
        self.store = Store(os.path.join(self.dir.name, "n.db"), clock=lambda: self.now)
        self.conf = {"monitors": {"a": fiche()}}
        self.reply, self.calls = (True, 5.0, "", None), 0
        self.m = self.new()

    def tearDown(self):
        self.m.close(); self.store.close(); self.dir.cleanup()

    def new(self):
        return Monitors(self.store, self.conf, probe=self.fake, clock=lambda: self.now)

    def fake(self, m):
        self.calls += 1
        if isinstance(self.reply, Exception): raise self.reply
        return self.reply

    def step(self, seconds=60, reply=None):
        if reply is not None: self.reply = reply
        self.now += seconds
        self.m.tick(); self.m.wait(); self.m.tick()

    def one(self):
        return self.m.state()[0]

    DOWN = (False, None, "timeout", None)

    def test_a_honeypot_is_never_probed_nor_down(self):
        trap = []
        self.m.close(); self.m = Monitors(self.store, self.conf, probe=self.fake, clock=lambda: self.now, avoid=lambda: trap)
        self.step(0, self.DOWN); self.assertEqual(self.calls, 1)
        for kind, target in (("tcp", "192.0.2.90"), ("http", "http://192.0.2.90:81/x"), ("tcp", "2001:DB8::9")):
            trap[:] = ["192.0.2.90", "2001:db8::9"]; self.conf["monitors"]["a"] = fiche(kind=kind, target=target)
            for _ in range(3): self.step(60)
            self.assertEqual((self.calls, self.one()["state"], self.one()["why"], self.m.down()), (1, "unknown", "honeypot", []), target)
        trap.clear(); self.step(60, (True, 5.0, "", None))
        self.assertEqual((self.calls, self.one()["state"], self.one()["why"]), (2, "up", ""))

    def test_up_then_confirmed_down_then_back(self):
        self.step(0)
        self.assertEqual((self.one()["state"], self.one()["ms"]), ("up", 5.0))
        self.step(60, self.DOWN); first = self.now
        self.assertEqual(self.one()["state"], "pending")
        self.assertEqual(self.m.down(), [])
        self.step(20)
        self.assertEqual((self.one()["state"], self.one()["why"]), ("down", "timeout"))
        self.assertEqual([x["id"] for x in self.m.down()], ["a"])
        inc = self.m.detail("a", 24)["incidents"]
        self.assertEqual((len(inc), inc[0]["t"], inc[0]["end"]), (1, int(first), None))
        self.step(20, (True, 7.0, "", None))
        self.assertEqual(self.one()["state"], "up")
        self.assertEqual(self.m.detail("a", 24)["incidents"][0]["end"], int(self.now))
        self.assertEqual([b[0] for b in self.one()["beats"]], [1, 2, 0, 1])
        self.assertAlmostEqual(self.one()["up"]["24"], 66.67, 1)

    def test_nothing_probed_before_its_time(self):
        self.step(0); self.step(10)
        self.assertEqual(self.calls, 1)

    def test_unknown_is_neither_down_nor_recorded(self):
        for _ in range(3): self.step(60, (None, None, "ping_denied", None))
        self.assertEqual((self.one()["state"], self.one()["beats"], self.m.down()), ("unknown", [], []))
        self.assertIsNone(self.one()["up"]["24"])

    def test_a_crashing_probe_is_unknown_and_the_loop_goes_on(self):
        self.step(0, RuntimeError("x"))
        self.assertEqual((self.one()["state"], self.one()["why"]), ("unknown", "RuntimeError"))
        self.step(60, (True, 1.0, "", None))
        self.assertEqual(self.one()["state"], "up")

    def test_maintenance_does_not_probe_alert_or_lower_uptime(self):
        self.step(0); self.step(60, self.DOWN); self.step(20)
        self.conf["monitors"]["a"] = fiche(pause=True)
        n = self.calls
        self.step(60)
        self.assertEqual((self.calls, self.one()["state"], self.m.down()), (n, "pause", []))
        self.assertIsNotNone(self.m.detail("a", 24)["incidents"][0]["end"])

    def test_open_incident_survives_a_restart(self):
        self.step(0, self.DOWN); self.step(20)
        self.m.close(); self.m = self.new()
        self.step(60); self.step(20)
        self.assertEqual(len(self.m.detail("a", 24)["incidents"]), 1)

    def test_history_is_reloaded(self):
        self.step(0); self.step(60)
        self.m.close(); self.m = self.new()
        self.assertEqual(len(self.one()["beats"]), 2)

    def test_a_new_target_starts_afresh_and_a_removed_one_is_forgotten(self):
        self.step(0, self.DOWN); self.step(20)
        self.conf["monitors"]["a"] = fiche(target="192.0.2.9")
        self.reply = (True, 1.0, "", None); self.step(1)
        self.assertEqual(self.one()["state"], "up")
        self.conf["monitors"].clear(); self.step(1)
        self.assertEqual(self.m.state(), [])
        self.assertIsNone(self.m.detail("a", 24))
        self.assertEqual(self.store.beats("a", 0), [])

    def test_switched_off_is_not_shown_as_down(self):
        self.step(0, self.DOWN); self.step(20)
        self.conf["monitors"]["a"] = fiche(on=False); self.step(60)
        self.assertEqual((self.one()["state"], self.m.down()), ("off", []))

    def test_series_stay_short(self):
        for _ in range(400): self.step(60)
        self.assertLessEqual(len(self.m.detail("a", 24)["series"]), 300)
        self.assertIn(len(self.m.detail("a", 720)["series"]), (3, 4))
        self.assertEqual(len(self.one()["beats"]), 50)

    def test_old_beats_are_purged_but_uptime_is_kept(self):
        self.step(0); self.now += 3 * 86400; self.store.purge()
        self.assertEqual(self.store.beats("a", 0), [])
        self.assertEqual(self.store.uptime("a", int(self.now) - 7 * 86400), 100.0)


if __name__ == "__main__":
    unittest.main()
