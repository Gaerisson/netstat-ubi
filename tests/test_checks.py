"""Sondes de l'audit contre de faux serveurs locaux : elles constatent, sans jamais présenter d'identifiant."""
import socket, ssl, threading, time, unittest

from app.modules import checks
from app.modules.checks import Checks, probe, upnp
from app.modules.tools import MUTE

from .certs import EXPIRED, READY, VALID, chain


class Server:
    """Retient tout ce qu'il reçoit ; répond `answer` à la première demande."""
    def __init__(self, answer=b"", ctx=None):
        self.got, self.answer, self.ctx = b"", answer, ctx
        self.s = socket.create_server(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            c.settimeout(2)
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True)
            if d := c.recv(4096):
                self.got += d
                c.sendall(self.answer)
        except OSError:
            pass
        finally:
            c.close()


def page(body="", status="200 OK", *head):
    return ("\r\n".join([f"HTTP/1.0 {status}", *head]) + "\r\n\r\n" + body).encode()


def ctx(which, low=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if low:
        c.set_ciphers("ALL:@SECLEVEL=0")
        c.minimum_version = low
    c.load_cert_chain(chain(which))
    return c


LOGIN = page('<form><input type="password" name="p"></form>')


class Probe(unittest.TestCase):
    def serve(self, *a, **k):
        s = Server(*a, **k); self.addCleanup(s.s.close)
        return s

    def look(self, web=(), tls=(), other=()):
        n = lambda l: {s.port for s in l}
        return probe("127.0.0.1", sorted(n(web) | n(tls) | n(other)), n(web), n(tls), wait=1)

    def test_a_sign_in_page_without_encryption(self):
        a, b, c = self.serve(LOGIN), self.serve(page("bonjour")), self.serve(page("", "401 Unauthorized", 'WWW-Authenticate: Basic realm="x"'))
        r = self.look(web=[a, b, c])
        self.assertEqual((r["open"], r["login"], r["secure"]), (sorted([a.port, b.port, c.port]), sorted([a.port, c.port]), False))

    def test_a_page_that_sends_to_https_is_not_a_sign_in_page_in_clear(self):
        a = self.serve(page('<input type="password">', "301 Moved", "Location: https://127.0.0.1/"))
        self.assertEqual(self.look(web=[a])["login"], [])

    @unittest.skipUnless(READY, "openssl absent")
    def test_https_is_seen_with_its_certificate(self):
        good, late = self.serve(LOGIN, ctx(VALID)), self.serve(LOGIN, ctx(EXPIRED))
        r = self.look(tls=[good, late])
        self.assertTrue(r["secure"])
        self.assertEqual(list(r["expired"]), [late.port]); self.assertGreater(r["expired"][late.port], 0)
        self.assertEqual((r["old"], r["fail"]), ({}, []))

    @unittest.skipUnless(READY, "openssl absent")
    def test_old_tls_is_reported_by_version(self):
        s = self.serve(LOGIN, ctx(VALID, ssl.TLSVersion.TLSv1))
        self.assertEqual(self.look(tls=[s])["old"], {s.port: ["1.0", "1.1"]})

    @unittest.skipUnless(READY, "openssl absent")
    def test_a_failing_check_leaves_the_others(self):
        a = self.serve(LOGIN); t = self.serve(LOGIN, ctx(EXPIRED))
        old, checks._older = checks._older, lambda *k: 1 / 0
        self.addCleanup(setattr, checks, "_older", old)
        r = self.look(web=[a], tls=[t])
        self.assertEqual((r["fail"], r["login"], list(r["expired"])), (["tls"], [a.port], [t.port]))

    def test_a_silent_device_opens_nothing(self):
        s = socket.create_server(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
        r = probe("127.0.0.1", [p], {p}, set(), wait=.3)
        self.assertEqual((r["open"], r["login"]), ([], []))

    def test_a_refusal_proves_the_device_is_awake(self):
        s = socket.create_server(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
        self.assertTrue(checks._awake("127.0.0.1", [p], 4))
        old, checks.socket.create_connection = checks.socket.create_connection, lambda *a: (_ for _ in ()).throw(TimeoutError())
        self.addCleanup(setattr, checks.socket, "create_connection", old)
        self.assertFalse(checks._awake("192.0.2.1", [80, 443], .1))

    def test_no_credential_is_ever_presented(self):
        """Une page demande un mot de passe : la sonde fait une seule lecture anonyme. Telnet et bases ne reçoivent rien."""
        a, b, mute = self.serve(LOGIN), self.serve(page("", "401 Unauthorized", 'WWW-Authenticate: Basic realm="x"')), self.serve(b"login: ")
        self.look(web=[a, b], other=[mute]); time.sleep(.1)
        for s in (a, b):
            head = s.got.decode().lower()
            self.assertEqual(head.count("get / http/1.0"), 1)
            for w in ("authorization", "cookie", "post ", "password", "user=", "@"):
                self.assertNotIn(w, head)
        self.assertEqual(mute.got, b"")

    def test_print_ports_are_left_alone(self):
        self.assertFalse(set(checks.PORTS) & set(MUTE))
        self.assertLess(len(checks.PORTS), 40)

    def test_the_wider_list_adds_to_the_usual_one_and_spares_printers(self):
        self.assertTrue(set(checks.PORTS) < set(checks.WIDE)); self.assertFalse(set(checks.WIDE) & set(MUTE))
        self.assertLess(len(checks.WIDE), 100)


class Upnp(unittest.TestCase):
    def test_an_answer_means_active_and_silence_means_none_seen(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); self.addCleanup(s.close)
        def answer():
            d, a = s.recvfrom(2048)
            self.assertIn(b"M-SEARCH", d)
            s.sendto(b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n", a)
        threading.Thread(target=answer, daemon=True).start()
        self.assertIs(upnp("127.0.0.1", 1, s.getsockname()[1]), True)
        self.assertIs(upnp("127.0.0.1", .2, s.getsockname()[1]), False)
        self.assertIsNone(upnp("pas une adresse", .2))


class Run(unittest.TestCase):
    def wait(self, c):
        end = time.time() + 5
        while c.state()["on"] and time.time() < end:
            time.sleep(.01)

    def test_every_target_gets_its_result_even_when_one_breaks(self):
        out = {}
        def fake(ip, pace=None):
            if ip.endswith(".3"): raise RuntimeError
            return {"open": [80]}
        c = Checks(fake, 1000)
        self.assertTrue(c.start([("a", "192.0.2.2"), ("b", "192.0.2.3"), ("c", "192.0.2.4")], lambda i, ip, r: out.update({i: r})))
        self.wait(c)
        self.assertEqual(out, {"a": {"open": [80]}, "b": None, "c": {"open": [80]}})
        self.assertEqual((c.state()["done"], c.state()["total"]), (3, 3))

    def test_one_run_at_a_time_and_stop(self):
        go = threading.Event()
        c = Checks(lambda ip, pace=None: go.wait(2), 1000)
        l = [(str(i), "192.0.2.2") for i in range(50)]
        self.assertTrue(c.start(l, lambda *a: None)); self.assertFalse(c.start(l, lambda *a: None))
        c.stop(); go.set(); self.wait(c)
        self.assertFalse(c.state()["on"]); self.assertLess(c.state()["done"], 50)

    def test_connections_are_spaced(self):
        n = []
        c = Checks(lambda ip, pace=None: [pace() or n.append(time.monotonic()) for _ in range(3)], 50)
        c.start([("a", "192.0.2.2"), ("b", "192.0.2.3")], lambda *a: None); self.wait(c)
        self.assertGreaterEqual(max(n) - min(n), .08)


if __name__ == "__main__":
    unittest.main()
