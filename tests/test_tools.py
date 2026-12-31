"""Boîte à outils : essais lancés à la main."""
import json, socket, socketserver, struct, threading, time, unittest
from app.modules import tools
from app.modules.tools import Toolbox

HALT = threading.Event


def run(gen):
    rows = []
    try:
        while True:
            rows.append(next(gen))
    except StopIteration as x:
        return rows, x.value


def serve(case, handle):
    class H(socketserver.BaseRequestHandler):
        def handle(self): handle(self.request)

    class S(socketserver.ThreadingTCPServer):
        allow_reuse_address = daemon_threads = True
    s = S(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    case.addCleanup(s.server_close); case.addCleanup(s.shutdown)
    return s.server_address[1]


class TestPing(unittest.TestCase):
    def test_a_series_gives_loss_and_spread(self):
        l = iter([(True, 10, "", None), (False, None, "timeout", None), (True, 30, "", None), (True, 20, "", None)])
        rows, end = run(tools.ping("192.0.2.1", HALT(), {"count": 4}, probe=lambda m: next(l), wait=0))
        self.assertEqual([r["ms"] for r in rows], [10, None, 30, 20])
        self.assertEqual(end, {"sent": 4, "got": 3, "loss": 25.0, "min": 10, "avg": 20.0, "max": 30, "jitter": 15.0})

    def test_a_refused_ping_is_an_error_not_a_loss(self):
        with self.assertRaises(tools.Stop) as x:
            run(tools.ping("192.0.2.1", HALT(), {"count": 4}, probe=lambda m: (None, None, "ping_denied", None), wait=0))
        self.assertEqual(x.exception.args[0], "ping_denied")

    def test_everything_lost(self):
        _, end = run(tools.ping("192.0.2.1", HALT(), {"count": 2}, probe=lambda m: (False, None, "timeout", None), wait=0))
        self.assertEqual((end["loss"], end["avg"], end["jitter"]), (100.0, None, None))


    def test_each_try_says_how_many_were_lost_so_far(self):
        l = iter([(False, None, "timeout", None), (True, 5, "", None), (False, None, "timeout", None)])
        rows, _ = run(tools.ping("192.0.2.1", HALT(), {"count": 3}, probe=lambda m: next(l), wait=0))
        self.assertEqual([r["lost"] for r in rows], [1, 1, 2])

    def test_zero_means_until_stopped_within_an_hour(self):
        self.assertEqual(tools.OPTIONS["ping"]({"count": 0}), {"count": 3600})
        self.assertEqual(tools.OPTIONS["ping"]({}), {"count": 10})
        for n in (False, 101, -1, 3600):
            with self.assertRaises(ValueError, msg=n): tools.OPTIONS["ping"]({"count": n})


class TestTrace(unittest.TestCase):
    def test_a_time_exceeded_message_names_the_router(self):
        err = struct.pack("=IBBBBII", 113, 2, 11, 0, 0, 0, 0) + struct.pack("=HH4s8x", socket.AF_INET, 0, socket.inet_aton("198.51.100.7"))
        self.assertEqual(tools.offender(err), ("198.51.100.7", 11, 0))
        self.assertIsNone(tools.offender(b"court"))

    def test_the_route_stops_at_the_target(self):
        path = {1: ("192.168.9.1", 1.0, False), 2: (None, None, False), 3: ("192.0.2.9", 9.0, True)}
        rows, end = run(tools.trace("192.0.2.9", HALT(), {}, hop=lambda ip, ttl, wait: path[ttl]))
        self.assertEqual([(r["ttl"], r["ip"]) for r in rows], [(1, "192.168.9.1"), (2, None), (3, "192.0.2.9")])
        self.assertEqual(end, {"hops": 3, "end": True})

    def test_it_gives_up_after_silence(self):
        rows, end = run(tools.trace("192.0.2.9", HALT(), {}, hop=lambda ip, ttl, wait: (None, None, False)))
        self.assertFalse(end["end"]); self.assertLessEqual(len(rows), 8)

    def test_where_the_system_cannot_say_so_plainly(self):
        def no(*a): raise OSError
        with self.assertRaises(tools.Stop) as x:
            run(tools.trace("192.0.2.9", HALT(), {}, hop=no))
        self.assertEqual(x.exception.args[0], "trace_denied")


class TestDns(unittest.TestCase):
    def answer(self, q):
        rr = lambda t, d: b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 60, len(d)) + d
        return q[:2] + b"\x81\x80\0\1\0\3\0\0\0\0" + q[12:] + rr(5, b"\3www\xc0\x0c") + rr(1, b"\xc0\0\2\5") + rr(16, b"\5salut")

    def test_the_records_are_read(self):
        q = tools.question("exemple.test", "A", b"ab")
        self.assertEqual(tools.records(self.answer(q)), ("", [
            {"type": "CNAME", "data": "www.exemple.test", "ttl": 60}, {"type": "A", "data": "192.0.2.5", "ttl": 60}, {"type": "TXT", "data": "salut", "ttl": 60}]))

    def test_a_name_that_points_at_itself_does_not_loop(self):
        q = tools.question("a.test", "A", b"ab"); d = q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:]
        with self.assertRaises(ValueError): tools.records(d + bytes([0xc0, len(d)]) + struct.pack(">HHIH", 1, 1, 60, 4) + b"\0" * 4)

    def test_an_address_is_asked_backwards(self):
        self.assertIn(b"\x015\x012\x010\x03192\x07in-addr\x04arpa", tools.question("192.0.2.5", "PTR", b"ab"))

    def test_each_server_answers_for_itself(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); self.addCleanup(s.close)
        def go():
            q, a = s.recvfrom(512); s.sendto(self.answer(q), a)
        threading.Thread(target=go, daemon=True).start()
        def ask(server, q): return tools.ask(server, q, port=s.getsockname()[1], wait=.5) if server == "127.0.0.1" else (_ for _ in ()).throw(TimeoutError())
        rows, end = run(tools.dns("exemple.test", HALT(), {"servers": ["127.0.0.1", "192.0.2.53"], "type": "A"}, ask=ask))
        self.assertEqual([r["error"] for r in rows], ["", "timeout"]); self.assertEqual(len(rows[0]["records"]), 3); self.assertEqual(end, {"same": True})


class TestPorts(unittest.TestCase):
    def test_the_list_is_read(self):
        self.assertEqual(tools.ports("22, 80,8000-8002"), [22, 80, 8000, 8001, 8002]); self.assertIn(443, tools.ports(""))
        for bad in ("0", "70000", "5-2", "x", "1-65535,1-2-3"):
            with self.assertRaises(ValueError, msg=bad): tools.ports(bad)

    def test_open_ports_are_identified(self):
        web = serve(self, lambda c: (c.recv(500), c.sendall(b"HTTP/1.0 200 OK\r\nServer: nginx/1.0\r\n\r\n<html><title> Ma  page &amp; moi</title>")))
        ssh = serve(self, lambda c: c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n"))
        rows, end = run(tools.scan("127.0.0.1", HALT(), {"ports": sorted([web, ssh])}))
        d = {r["port"]: r for r in rows}
        self.assertEqual(d[web], {"port": web, "kind": "http", "title": "Ma page & moi", "server": "nginx/1.0", "text": ""})
        self.assertEqual((d[ssh]["kind"], d[ssh]["text"]), ("", "SSH-2.0-OpenSSH_9.6")); self.assertEqual(end, {"tried": 2, "open": 2})

    def test_a_printer_port_receives_nothing(self):
        got = []
        def h(c):
            c.settimeout(2); got.append(c.recv(100))
        p = serve(self, h)
        r = tools.identify("127.0.0.1", p, mute={p}); time.sleep(.1)
        self.assertEqual((r["kind"], b"".join(got)), ("", b"")); self.assertIn(9100, tools.MUTE)

    def test_a_banner_never_carries_control_characters(self):
        p = serve(self, lambda c: c.sendall(b"\x1b[31mrouge\0\r\nsuite" + b"x" * 500))
        t = tools.identify("127.0.0.1", p)["text"]
        self.assertTrue(t.isprintable()); self.assertLessEqual(len(t), 120)


class TestWake(unittest.TestCase):
    def test_the_packet(self):
        p = tools.magic("AA-bb:cc:00:11:22"); self.assertEqual(p, b"\xff" * 6 + bytes.fromhex("aabbcc001122") * 16)
        for bad in ("", "aa:bb", "zz:bb:cc:00:11:22", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"):
            with self.assertRaises(ValueError, msg=bad): tools.magic(bad)

    def test_success_is_what_answers_afterwards(self):
        sent, l = [], iter([False, False, True])
        rows, end = run(tools.wake("192.168.9.20", HALT(), {"mac": "aa:bb:cc:00:11:22"}, send=lambda p, to: sent.append(to), probe=lambda m: (next(l), 1, "", None), wait=0))
        self.assertEqual(end, {"before": False, "awake": True}); self.assertIn("255.255.255.255", sent); self.assertIn("192.168.9.255", sent)
        _, end = run(tools.wake("192.168.9.20", HALT(), {"mac": "aa:bb:cc:00:11:22"}, send=lambda *a: None, probe=lambda m: (False, None, "timeout", None), wait=0))
        self.assertEqual(end, {"before": False, "awake": False})


class TestIperf(unittest.TestCase):
    """Un serveur iperf3 minimal : le client doit suivre le protocole pas à pas."""
    def server(self, reverse, busy=False):
        self.params, streams, ctrl, self.over = {}, [], {}, threading.Event()

        def rd(c, n):
            b = b""
            while len(b) < n:
                x = c.recv(n - len(b))
                if not x: raise ConnectionError
                b += x
            return b
        js = lambda c: json.loads(rd(c, struct.unpack(">I", rd(c, 4))[0]))

        def h(c):
            cookie = rd(c, 37)
            if ctrl:
                streams.append(cookie == ctrl["cookie"]); ctrl["ready"].set()
                n = 0
                try:
                    if reverse:
                        while True: c.sendall(b"z" * 65536)
                    while x := c.recv(65536): n += len(x); ctrl["n"] = n
                except OSError: pass
                return
            if busy: return c.sendall(b"\xff")
            ctrl.update(cookie=cookie, ready=threading.Event(), n=0)
            c.sendall(b"\x09"); self.params.update(js(c)); c.sendall(b"\x0a"); ctrl["ready"].wait(3)
            c.sendall(b"\x01\x02"); self.assertEqual(rd(c, 1), b"\x04"); c.sendall(b"\x0d"); self.mine = js(c)
            d = json.dumps({"cpu_util_total": 1, "cpu_util_user": 1, "cpu_util_system": 0, "sender_has_retransmits": 0,
                            "streams": [{"id": 1, "bytes": 5000000, "retransmits": -1, "jitter": 0, "errors": 0, "packets": 0}]}).encode()
            c.sendall(struct.pack(">I", len(d)) + d + b"\x0e"); self.last = rd(c, 1); self.over.set()
        self.streams = streams
        return serve(self, h)

    def go(self, reverse):
        p = self.server(reverse)
        rows, end = run(tools.speed("127.0.0.1", HALT(), {"port": p, "secs": 1, "reverse": reverse, "streams": 1}, tick=.2))
        self.assertGreaterEqual(len(rows), 3); self.assertTrue(all(r["bps"] > 0 for r in rows)); self.assertEqual(self.streams, [True])
        self.assertEqual((self.params["tcp"], self.params["time"], self.params["parallel"], self.params.get("reverse", False)), (True, 1, 1, reverse))
        self.assertTrue(self.over.wait(3))             # le client a fini ; le serveur d'essai lit encore son dernier octet
        self.assertEqual(self.mine["streams"][0]["id"], 1); self.assertEqual(self.last, b"\x10")
        return end

    def test_sending_counts_what_the_server_received(self):
        self.assertEqual(self.go(False)["bytes"], 5000000)

    def test_receiving_counts_what_arrived_here(self):
        end = self.go(True); self.assertGreater(end["bytes"], 0); self.assertNotEqual(end["bytes"], 5000000)

    def test_a_busy_server_says_so(self):
        with self.assertRaises(tools.Stop) as x: run(tools.speed("127.0.0.1", HALT(), {"port": self.server(False, busy=True), "secs": 1, "reverse": False, "streams": 1}))
        self.assertEqual(x.exception.args[0], "busy_there")


class TestBox(unittest.TestCase):
    def box(self, gen, **k):
        return Toolbox(kinds={"ping": gen, "ports": gen, "speed": gen, "wake": gen, "dns": gen}, resolve=lambda t: {"nas.test": "192.168.9.5", "web.test": "203.0.113.5"}.get(t, t), **k)

    def wait(self, b):
        end = time.time() + 3
        while b.state()["on"] and time.time() < end: time.sleep(.01)
        return b.state()

    def test_one_run_at_a_time_and_its_result_stays(self):
        go = threading.Event()
        def gen(ip, halt, o):
            yield {"ip": ip}; go.wait(2); return {"fin": 1}
        b = self.box(gen); self.assertTrue(b.start("ping", {"target": "nas.test"})); self.assertFalse(b.start("ping", {"target": "nas.test"}))
        go.set(); s = self.wait(b)
        self.assertEqual((s["kind"], s["target"], s["ip"], s["rows"], s["sum"], s["error"]), ("ping", "nas.test", "192.168.9.5", [{"ip": "192.168.9.5"}], {"fin": 1}, ""))

    def test_a_long_ping_keeps_its_last_tries_only(self):
        def gen(ip, halt, o):
            for n in range(700): yield {"n": n + 1}
            return {"sent": 700}
        b = self.box(gen); b.start("ping", {"target": "nas.test"}); s = self.wait(b)
        self.assertEqual((len(s["rows"]), s["rows"][0]["n"], s["rows"][-1]["n"], s["sum"]), (300, 401, 700, {"sent": 700}))

    def test_ports_and_speed_stay_at_home(self):
        b = self.box(lambda *a: iter(()))
        for kind in ("ports", "speed", "wake"):
            for t in ("web.test", "8.8.8.8", "127.0.0.1"):
                with self.assertRaises(ValueError, msg=(kind, t)): b.start(kind, {"target": t, "mac": "aa:bb:cc:00:11:22"})

    def test_a_honeypot_is_never_touched(self):
        b = self.box(lambda *a: iter(()), avoid=lambda: ["192.168.9.5"])
        with self.assertRaises(tools.Stop) as x: b.start("ping", {"target": "nas.test"})
        self.assertEqual(x.exception.args[0], "honeypot")

    def test_a_failure_is_named(self):
        def gen(ip, halt, o):
            yield {}; raise tools.Stop("ping_denied")
        b = self.box(gen); b.start("ping", {"target": "192.0.2.1"}); self.assertEqual(self.wait(b)["error"], "ping_denied")
        def bad(ip, halt, o):
            raise ConnectionRefusedError; yield
        b = self.box(bad); b.start("ping", {"target": "192.0.2.1"}); self.assertEqual(self.wait(b)["error"], "refused")

    def test_wrong_requests(self):
        b = self.box(lambda *a: iter(()))
        for kind, o in (("rm", {}), ("ping", {}), ("ping", {"target": "a b"}), ("ping", {"target": "-x"}), ("ping", {"target": "192.0.2.1", "count": 9999}), ("dns", {"target": "a.test", "type": "AXFR"})):
            with self.assertRaises(ValueError, msg=(kind, o)): b.start(kind, o)
