import http.client, json, os, socket, tempfile, threading, time, unittest
from app.packets import capture as K
from demo import packets as P
from tests.test_packets import C, S, T, session, udpd
from tests.test_server import Web

ROWS = session(data=P.hello("www.exemple.test"), reply=b"\x17\3\3\0\4zzzz") + [(T + 900000, udpd(C, "192.168.0.1", 50001, 53, P.dns_q("exemple.test")))]
FILE = P.pcap(ROWS)


class Clock:
    t = 1000.
    def __call__(self): return self.t


def source(raw):
    at = [0]
    def read(n):
        d = raw[at[0]:at[0] + n]; at[0] += len(d)
        return d
    return read


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.dir, self.clock = os.path.join(d.name, "captures"), Clock()
        self.k = K.Capture(self.dir, self.clock)
        self.addCleanup(self.k.clear)

    def files(self): return os.listdir(self.dir)

    def no(self, code, f, *a):
        with self.assertRaises(K.No) as x: f(*a)
        self.assertEqual(x.exception.args[0], code)

    def open(self, raw=FILE, **k): return self.k.open(source(raw), len(raw), **k)


class FromFile(Base):
    def test_a_file_is_read_and_kept_as_it_is(self):
        self.open(name="essai.pcap"); s = self.k.state()
        self.assertEqual((s["state"], s["n"], s["name"], s["flows"], s["cut"]), ("done", 6, "essai.pcap", 2, ""))
        self.assertEqual((s["t0"], s["t1"], s["size"]), (T, T + 900000, len(FILE)))
        self.assertEqual(sum(b[1] for b in s["curve"]["bins"]), 6)
        self.assertEqual({p["proto"] for p in s["protos"]}, {"tls", "dns"})
        with open(self.k.path(), "rb") as f: self.assertEqual(f.read(), FILE)

    def test_nothing_open(self):
        self.assertEqual(self.k.state()["state"], "none")
        for f, a in ((self.k.list, ("", 0, 10)), (self.k.packet, (0,)), (self.k.flows, ("",)), (self.k.follow, (0,)), (self.k.path, ())): self.no("empty", f, *a)

    def test_pages_filter_and_time(self):
        self.open(); r = self.k.list("", 2, 2)
        self.assertEqual((r["total"], [x["n"] for x in r["rows"]]), (6, [2, 3]))
        self.assertEqual((r["rows"][1]["proto"], r["rows"][1]["t"], r["rows"][1]["back"]), ("tls", 21000, False))
        r = self.k.list("proto:dns", 0, 10); self.assertEqual((r["total"], r["rows"][0]["n"]), (1, 5))
        self.assertEqual([x["n"] for x in self.k.list("", -2, 2)["rows"]], [4, 5])
        self.assertEqual(self.k.list("", 0, 2, at=30000)["start"], 4)

    def test_packet_flow_and_follow(self):
        self.open(); p = self.k.packet(3)
        self.assertEqual([x["name"] for x in p["layers"]][:3], ["Ethernet II", "IPv4", "TCP"])
        self.assertEqual(bytes.fromhex(p["hex"]), ROWS[3][1])
        self.no("empty", self.k.packet, 6); self.no("empty", self.k.packet, -1)
        r = self.k.flows("port:443"); self.assertEqual((r["total"], r["rows"][0]["name"]), (1, "www.exemple.test"))
        self.assertEqual([x["back"] for x in self.k.follow(r["rows"][0]["id"])["parts"]], [False, True])
        self.no("empty", self.k.follow, 99)

    def test_a_long_exchange_is_cut(self):
        with_data = session(data=b"a" * 1000)
        for i in range(40): with_data.append((T + 50000 + i, P.eth(P.ip4(C, S, 6, P.tcp(50000, 443, 1101 + i * 1000, 901, P.ACK, b"b" * 1000)))))
        self.open(P.pcap(with_data)); self.k.most = 5000
        r = self.k.follow(0); self.assertTrue(r["cut"]); self.assertLessEqual(sum(len(p.get("text", "")) for p in r["parts"]), 5000)

    def test_not_a_capture(self):
        for raw in (b"", b"PK\3\4" + bytes(500), b"\xd4\xc3"):
            self.no("format", self.open, raw)
            self.assertEqual((self.k.state()["state"], self.files()), ("none", []))

    def test_cut_in_the_middle_of_a_packet(self):
        self.open(FILE[:-7]); s = self.k.state(); self.assertEqual((s["n"], s["cut"]), (5, "broken"))

    def test_the_page_says_it_cut_the_file(self):
        self.open(FILE[:-7], cut=True); self.assertEqual(self.k.state()["cut"], "size")

    def test_too_many_packets(self):
        self.k.top = 3; self.open(); s = self.k.state(); self.assertEqual((s["n"], s["cut"]), (3, "packets"))

    def test_too_big_and_no_room(self):
        self.k.room = 100; self.no("size", self.open)
        self.k.room = 10 ** 8; self.k.free = lambda: 10 ** 6; self.no("space", self.open); self.assertEqual(self.k.state()["state"], "none")

    def test_an_interrupted_upload_leaves_nothing(self):
        self.no("format", self.k.open, source(FILE[:90]), len(FILE)); self.assertEqual((self.k.state()["state"], self.files()), ("none", []))

    def test_one_at_a_time_then_replaced(self):
        seen = []
        def read(n, r=source(FILE)):
            if not seen: seen.append(1); self.no("busy", self.open); self.no("busy", self.k.arm, 60)
            return r(n)
        self.k.open(read, len(FILE)); self.assertEqual(seen, [1])
        self.open(P.pcap(ROWS[:2])); self.assertEqual((self.k.state()["n"], len(self.files())), (2, 1))

    def test_erased_when_closed_after_an_hour_and_at_start(self):
        self.open(); self.k.clear(); self.assertEqual((self.k.state()["state"], self.files()), ("none", []))
        self.open(); self.clock.t += 3590; self.k.tick(); self.assertEqual(self.k.state()["state"], "done")
        self.clock.t += 20; self.k.tick(); self.assertEqual((self.k.state()["state"], self.files()), ("none", []))
        self.open(); other = os.path.join(self.dir, "autre.txt"); open(other, "w").close()
        K.Capture(self.dir, self.clock); self.assertEqual(self.files(), ["autre.txt"])


class Live(Base):
    def test_received_bit_by_bit(self):
        tok = self.k.arm(60, "tv"); self.assertEqual((self.k.state()["state"], self.k.state()["left"]), ("waiting", 120))
        self.k.accept(tok)
        for i in range(0, len(FILE), 50): self.assertTrue(self.k.feed(FILE[i:i + 50]))
        s = self.k.state(); self.assertEqual((s["state"], s["n"], s["left"], s["name"]), ("live", 6, 60, "tv"))
        self.assertEqual(self.k.list("", -1, 1)["rows"][0]["n"], 5)
        self.k.finish("end"); s = self.k.state(); self.assertEqual((s["state"], s["why"], s["cut"]), ("done", "end", ""))
        with open(self.k.path(), "rb") as f: self.assertEqual(f.read(), FILE)

    def test_token_once_and_in_time(self):
        tok = self.k.arm(60); self.no("expired", self.k.accept, "faux"); self.no("expired", self.k.accept, ""); self.k.accept(tok); self.no("expired", self.k.accept, tok)
        self.k.finish("end"); self.no("expired", self.k.accept, tok); self.k.clear()
        tok = self.k.arm(60); self.clock.t += 121; self.no("expired", self.k.accept, tok); self.k.tick(); self.assertEqual(self.k.state()["state"], "none")

    def test_duration_stop_and_size(self):
        run = self.k.accept(self.k.arm(60)); self.assertTrue(self.k.taking(run)); self.k.feed(FILE); self.clock.t += 61; self.k.tick()
        self.assertEqual((self.k.state()["why"], self.k.taking(run), self.k.feed(FILE)), ("time", False, False))
        run = self.k.accept(self.k.arm(60)); self.k.feed(FILE); self.k.stop(); self.assertEqual((self.k.state()["why"], self.k.taking(run)), ("stop", False))
        self.k.room = len(FILE) - 10; self.k.accept(self.k.arm(60)); self.assertFalse(self.k.feed(FILE))
        s = self.k.state(); self.assertEqual((s["state"], s["cut"], s["size"], s["n"]), ("done", "size", len(FILE) - 10, 5))

    def test_cut_mid_packet_keeps_the_rest(self):
        self.k.accept(self.k.arm(60)); self.k.feed(FILE[:-7]); self.k.finish("end"); s = self.k.state(); self.assertEqual((s["n"], s["cut"]), (5, "broken"))

    def test_nothing_or_something_else_received(self):
        for d in (b"", b"tcpdump: br9: No such device exists\n"):
            self.k.accept(self.k.arm(60)); self.k.feed(d); self.k.finish("end")
            s = self.k.state(); self.assertEqual((s["state"], s["why"], self.files()), ("none", "format" if d else "nothing", []))

    def test_waiting_cancelled(self):
        tok = self.k.arm(60); self.k.stop(); self.assertEqual(self.k.state()["state"], "none"); self.no("expired", self.k.accept, tok)

    def test_duration_is_bounded(self):
        for s, w in ((1, 10), (9999, 600)): self.k.accept(self.k.arm(s)); self.k.feed(FILE[:24]); self.assertEqual(self.k.state()["left"], w); self.k.clear()

    def test_countdown_starts_with_the_first_bytes(self):
        """Le mot de passe SSH se tape après la connexion : ce temps ne compte pas."""
        self.k.accept(self.k.arm(10)); self.clock.t += 60; self.k.tick(); self.assertEqual((self.k.state()["state"], self.k.state()["left"]), ("live", 60))
        self.k.feed(FILE[:24]); self.assertEqual(self.k.state()["left"], 10)
        self.clock.t += 5; self.k.feed(FILE[24:]); self.assertEqual(self.k.state()["left"], 5); self.k.clear()

    def test_disk_full(self):
        self.k.accept(self.k.arm(60)); self.k.feed(FILE[:200])
        class Full:
            def write(self, d): raise OSError(28, "plein")
            def close(self): pass
        self.k.file.close(); self.k.file = Full(); self.assertFalse(self.k.feed(FILE[200:]))
        self.assertEqual((self.k.state()["state"], self.k.state()["why"]), ("done", "space"))


ROUTES = (("GET", "/api/capture"), ("GET", "/api/capture/list"), ("GET", "/api/capture/packet?n=0"), ("GET", "/api/capture/flows"), ("GET", "/api/capture/follow?id=0"),
          ("GET", "/api/capture/file"), ("POST", "/api/capture/arm"), ("POST", "/api/capture/stop"), ("POST", "/api/capture/clear"))


class Routes(Web):
    def prepare(self, path):
        from app.config import Config
        Config(path).set_open()

    def on(self):
        self.assertEqual(self.req("POST", "/api/settings", {"packets": {"enabled": True}})[0].status, 200)
        r, _ = self.req("POST", "/api/act/code", {"code": "code-de-test-1"}); self.assertEqual(r.status, 200)
        self.c = {"Cookie": r.getheader("Set-Cookie").split(";")[0]}

    def send(self, raw, path="/api/capture/open", m="POST", **h):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(m, path, raw, {"X-NetStat": "1", "Content-Type": "application/octet-stream", **{k.replace("_", "-"): v for k, v in h.items()}})
        r = c.getresponse(); d = r.read(); c.close()
        return r.status, json.loads(d)

    def state(self): return self.js("GET", "/api/capture", **self.c)[1]

    def until(self, f):
        for _ in range(100):
            if f(): return
            time.sleep(.03)
        self.fail("trop long")

    def test_off_then_locked(self):
        for m, p in ROUTES: self.assertEqual(self.js(m, p, {} if m == "POST" else None), (409, {"error": "off"}), p)
        self.assertEqual(self.send(FILE), (409, {"error": "off"})); self.assertEqual(self.send(FILE, "/api/capture/in", "PUT", X_Capture="x")[1], {"error": "off"})
        self.on()
        for m, p in ROUTES: self.assertEqual(self.js(m, p, {} if m == "POST" else None), (403, {"error": "locked"}), p)
        self.assertEqual(self.send(FILE), (403, {"error": "locked"})); self.assertEqual(self.app.capture.state()["state"], "none")

    def test_open_read_export_erase(self):
        self.on(); s, d = self.send(FILE, X_Name="essai%20%C3%A9.pcap", **self.c); self.assertEqual((s, d["state"], d["n"], d["name"]), (200, "done", 6, "essai é.pcap"))
        s, d = self.js("GET", "/api/capture/list?q=proto:tls&n=2", **self.c); self.assertEqual((s, d["total"], len(d["rows"])), (200, 5, 2)); self.assertIn(S, d["hosts"])
        self.assertEqual(self.js("GET", "/api/capture/packet?n=3", **self.c)[1]["layers"][0]["name"], "Ethernet II")
        s, d = self.js("GET", "/api/capture/flows", **self.c); self.assertEqual((s, d["total"], d["points"]), (200, 2, []))
        self.assertEqual(self.js("GET", "/api/capture/follow?id=0", **self.c)[0], 200)
        r, d = self.req("GET", "/api/capture/file", **self.c); self.assertEqual((r.status, d), (200, FILE)); self.assertRegex(r.getheader("Content-Disposition"), r'attachment; filename="[\w-]+\.pcap"')
        self.assertEqual(self.js("GET", "/api/capture/packet?n=99", **self.c)[0], 404); self.assertEqual(self.js("GET", "/api/capture/packet?n=x", **self.c)[0], 400)
        self.assertEqual(self.js("POST", "/api/capture/clear", {}, **self.c)[0], 200); self.assertEqual(self.state()["state"], "none")
        self.assertEqual(self.js("GET", "/api/capture/file", **self.c), (404, {"error": "empty"}))

    def test_refused_files_and_senders(self):
        self.on(); self.assertEqual(self.send(b"rien du tout", **self.c), (400, {"error": "format"}))
        self.app.capture.room = 100; self.assertEqual(self.send(FILE, **self.c), (413, {"error": "size"}))
        self.app.capture.room = 10 ** 8; self.app.capture.free = lambda: 0; self.assertEqual(self.send(FILE, **self.c), (507, {"error": "space"}))
        self.assertEqual(self.send(FILE, X_NetStat="0", **self.c)[0], 403); self.assertEqual(self.send(FILE, Origin="http://mauvais.test", **self.c)[0], 403)
        self.assertEqual(self.send(FILE, Host="mauvais.test", **self.c)[0], 403); self.assertEqual(self.state()["state"], "none")

    def put(self, tok, expect=False):
        s = socket.create_connection(("127.0.0.1", self.port), 5); self.addCleanup(s.close)
        s.sendall(f"PUT /api/capture/in HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nX-Capture: {tok}\r\n{'Expect: 100-continue' + chr(13) + chr(10) if expect else ''}\r\n".encode())
        return s

    def test_live(self):
        self.on(); s, d = self.js("POST", "/api/capture/arm", {"seconds": 60, "name": "tv"}, **self.c); self.assertEqual(s, 200); tok = d["token"]
        self.assertEqual(self.js("POST", "/api/capture/arm", {"seconds": 60}, **self.c), (409, {"error": "busy"}))
        self.assertEqual(self.send(FILE, **self.c), (409, {"error": "busy"})); self.assertNotIn(tok, json.dumps(self.state()))
        c = self.put(tok, True); self.assertIn(b"100 Continue", c.recv(200))
        for i in range(0, len(FILE), 61): p = FILE[i:i + 61]; c.sendall(b"%x;x=1\r\n" % len(p) + p + b"\r\n")
        self.until(lambda: self.state()["n"] == 6); self.assertEqual(self.state()["state"], "live")
        c.sendall(b"0\r\n\r\n"); self.assertIn(b"200 OK", c.recv(300)); s = self.state(); self.assertEqual((s["state"], s["why"], s["cut"]), ("done", "end", ""))
        self.assertEqual(self.send(FILE, "/api/capture/in", "PUT", X_Capture=tok), (403, {"error": "expired"}))
        self.assertEqual(self.req("GET", "/api/capture/file", **self.c)[1], FILE)

    def test_the_sender_disappears(self):
        self.on(); tok = self.js("POST", "/api/capture/arm", {"seconds": 60}, **self.c)[1]["token"]; c = self.put(tok)
        c.sendall(b"%x\r\n" % 9999 + FILE[:-7]); self.until(lambda: self.state()["n"] == 5); c.close()
        self.until(lambda: self.state()["state"] == "done"); self.assertEqual((self.state()["why"], self.state()["cut"]), ("lost", "broken"))
        self.assertEqual(self.js("POST", "/api/capture/arm", {"seconds": 60}, **self.c)[0], 200)

    def test_stopped_from_the_page_while_silent(self):
        self.on(); tok = self.js("POST", "/api/capture/arm", {"seconds": 60}, **self.c)[1]["token"]; c = self.put(tok); c.settimeout(5)
        c.sendall(b"%x\r\n" % len(FILE) + FILE + b"\r\n"); self.until(lambda: self.state()["n"] == 6)
        self.assertEqual(self.js("POST", "/api/capture/stop", {}, **self.c)[1]["why"], "stop"); self.assertIn(b"200 OK", c.recv(300))

    def test_absurd_chunks(self):
        self.on()
        for bad in (b"zz\r\n", b"-5\r\n", b"1" * 5000, b"ffffffffffffffffff\r\n" + FILE):
            tok = self.js("POST", "/api/capture/arm", {"seconds": 60}, **self.c)[1]["token"]; c = self.put(tok); c.sendall(bad); c.close()
            self.until(lambda: self.state()["state"] in ("none", "done")); self.js("POST", "/api/capture/clear", {}, **self.c)

    def test_module_switched_off_erases(self):
        self.on(); self.send(FILE, **self.c); self.req("POST", "/api/settings", {"packets": {"enabled": False}}, **self.c)
        self.until(lambda: self.app.capture.state()["state"] == "none")

    def test_never_in_a_log_or_a_backup(self):
        self.on(); self.send(FILE, **self.c); self.assertNotIn("captures", json.dumps(self.app.conf.public()))


del Web
if __name__ == "__main__": unittest.main()
