import hmac, socket, threading, time, unittest
from app.modules import snmp as S
from app.modules.scan import Scan, engine, probe, subnet

ENGINE = bytes.fromhex("80") + (4526).to_bytes(3, "big") + b"\3" + bytes.fromhex("020000000003")


class Fake(threading.Thread):
    """Faux commutateur : table d'identifiants triés, v2c et v3 authentifié."""
    def __init__(self, data, community=b"lecture", user=b"net", auth="sha", password="motdepasse", stale=False):
        super().__init__(daemon=True)
        self.d, self.com, self.user, self.auth, self.stale, self.seen = dict(sorted((S.dotted(k), v) for k, v in data.items())), community, user, S.AUTH[auth], stale, []
        self.key = S.key(self.auth[0], password, ENGINE)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.bind(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]; self.start()

    def enc(self, v):
        return b"\x82\0" if v is None else S.octets(v) if isinstance(v, bytes) else S.oid(v) if isinstance(v, tuple) else S.tlv(0x46, v.to_bytes(9, "big"))

    def body(self, b, x):
        kind, n, _, l = S.rows(b, x); size = S.value(b, S.items(b, *x[1:])[2]); out = []
        for k, _, _ in l:
            if kind == S.GET: out.append((k, self.d.get(k)))
            else: out += [(o, self.d[o]) for o in self.d if o > k][:size] or [(k, None)]
        return S.tlv(S.REPLY, S.integer(n) + S.integer(0) + S.integer(0) + S.seq(*(S.seq(S.oid(k), self.enc(v)) for k, v in out)))

    def report(self, n, why): return S.tlv(S.REPORT, S.integer(n) + S.integer(0) + S.integer(0) + S.seq(S.seq(S.oid((1, 3, 6, 1, 6, 3, 15, 1, 1, why, 0)), S.integer(1))))

    def reply(self, b):
        l = S.items(b, *S.head(b, 0, len(b))[1:])
        if S.value(b, l[0]) == 1:
            return S.seq(S.integer(1), S.octets(self.com), self.body(b, l[2])) if S.value(b, l[1]) == self.com else None
        m = S.open3(b); usm = S.items(b, *S.head(b, l[2][1], l[2][2])[1:]); n = m["mid"]; sign = lambda x, f=1: self.sign(n, f, x)
        if not m["engine"]: return self.sign(n, 0, self.report(n, 4))
        if S.value(b, usm[3]) != self.user: return sign(self.report(n, 3), 0)
        i, j = m["at"]
        if b[i:j] != hmac.new(self.key, b[:i] + bytes(j - i) + b[j:], self.auth[0]).digest()[:self.auth[1]]: return sign(self.report(n, 5), 0)
        if self.stale: self.stale = False; return sign(self.report(n, 2))
        return sign(self.body(b, m["pdu"]))

    def sign(self, n, f, x):
        z = self.auth[1]; mk = lambda s: S.message3(n, f, ENGINE, 7, 1234, self.user, s, x)
        return mk(hmac.new(self.key, mk(bytes(z)), self.auth[0]).digest()[:z]) if f else mk(b"")

    def run(self):
        while True:
            try: b, a = self.s.recvfrom(65535)
            except OSError: return
            r = self.reply(b)
            if r: self.s.sendto(r, a)


IF, X, L = "1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1.", "1.0.8802.1.1.2.1.4.1.1."
def data():
    d = {S.SYSTEM[0]: b"MS510TX", S.SYSTEM[1]: (1, 3, 6, 1, 4, 1, 4526, 100), S.SYSTEM[2]: 360000, S.SYSTEM[3]: b"baie", S.SYSTEM[4]: bytes.fromhex("020000000003"),
         S.QFDB + ".1.2.0.0.0.0.16": 1, S.QFDB + ".1.2.0.0.0.0.17": 2, S.QFDB + ".1.2.0.0.0.0.18": 0, L + "4.0.2.1": 4, L + "5.0.2.1": bytes.fromhex("020000000002"),
         L + "7.0.2.1": b"eth0", L + "9.0.2.1": b"Salon", S.LOCAL + ".2": b"xg2", S.POE + ".1.2": 3}
    for n, i in ((1, 101), (2, 102)):
        d.update({f"{S.BASE}.{n}": i, f"{IF}3.{i}": 6, f"{IF}8.{i}": 1, f"{IF}14.{i}": n, f"{IF}20.{i}": 1, f"{X}1.{i}": b"xg%d" % n, f"{X}15.{i}": 10000, f"{X}6.{i}": 1000, f"{X}10.{i}": 5000})
    d.update({f"{IF}3.900": 24, f"{IF}8.900": 1})
    return d


class Wire(unittest.TestCase):
    def test_known_packet(self):
        a = S.Agent("x", community="public"); self.assertEqual(a._make(S.GET, [S.dotted("1.3.6.1.2.1.1.5.0")], 0)(1).hex(), "302602010104067075626c6963a019020101020100020100300e300c06082b060102010105000500")

    def test_published_keys(self):      # RFC 3414, A.3
        e = bytes(11) + b"\2"
        self.assertEqual((S.key("md5", "maplesyrup", e).hex(), S.key("sha1", "maplesyrup", e).hex()), ("526f5eed9fcce26f8964c2930787d82b", "6695febc9288e36282235fc7151f128497b38f3f"))

    def test_numbers(self):
        for v in (0, 1, 127, 128, 255, 256, 2 ** 31, -1, -129):
            b = S.integer(v); self.assertEqual(S.value(b, S.head(b, 0, len(b))), v)
        for o in ("1.3.6.1.4.1.4526", "1.0.8802.1.1", "2.999.3"):
            b = S.oid(S.dotted(o)); self.assertEqual(S.value(b, S.head(b, 0, len(b))), S.dotted(o))

    def test_damaged_packets_are_refused(self):
        b = S.discovery()
        for i in range(len(b)):
            with self.assertRaises((ValueError, IndexError, TypeError)): S.open3(b[:i])


class Talk(unittest.TestCase):
    def agent(self, f, **k):
        self.addCleanup(f.s.close); return S.Agent("127.0.0.1", f.port, timeout=.4, **k)

    def test_v2c(self):
        a = self.agent(Fake(data()), community="lecture"); self.assertEqual(a.get(S.SYSTEM[3], "1.3.9.9"), [b"baie", None]); self.assertEqual(len(a.walk(S.QFDB)), 3)

    def test_long_table_in_several_requests(self):
        a = self.agent(Fake({f"1.3.6.1.9.{i}": i for i in range(90)}), community="lecture"); self.assertEqual(len(a.walk("1.3.6.1.9")), 90)

    def test_v3_every_signature(self):
        for auth in S.AUTH:
            a = self.agent(Fake(data(), auth=auth, stale=True), version="3", user="net", auth=auth, password="motdepasse"); self.assertEqual(a.get(S.SYSTEM[3]), [b"baie"], auth)

    def refused(self, motif, f, **k):
        with self.assertRaises(S.SnmpError) as e: self.agent(f, **k).get(S.SYSTEM[3])
        self.assertEqual(e.exception.motif, motif)

    def test_refusals(self):
        self.refused("auth", Fake(data()), version="3", user="net", password="mauvaismot"); self.refused("auth", Fake(data()), version="3", user="autre", password="motdepasse")
        self.refused("silent", Fake(data()), community="autre")

    def test_unsigned_answer_is_ignored(self):
        f = Fake(data()); f.sign = lambda n, fl, x: S.message3(n, 0, ENGINE, 7, 1234, b"net", b"", x); self.refused("silent", f, version="3", user="net", password="motdepasse")

    def test_switch(self):
        f = Fake(data()); w = S.Switch(self.agent(f, community="lecture")); w.poll(); n = w.net
        self.assertEqual((n["name"], n["brand"], n["mac"], n["uptime"], len(n["ports"])), ("baie", "Netgear", "02:00:00:00:00:03", 3600, 2))
        p = n["ports"][1]; self.assertEqual((p["i"], p["name"], p["speed"], p["errors"], p["power"], p["poe"], p["down"]), (2, "xg2", 10000, 3, True, None, None))
        self.assertEqual((n["fdb"], n["neigh"]), ({"02:00:00:00:00:10": 1, "02:00:00:00:00:11": 2}, [{"port": 2, "mac": "02:00:00:00:00:02", "name": "Salon", "rport": "eth0"}]))
        f.d[S.dotted(X + "10.102")] += 125000; w.old = {k: (v[0] - 1, *v[1:]) for k, v in w.old.items()}; w.poll()
        self.assertTrue(.5 < w.net["ports"][1]["down"] <= 1.0); self.assertEqual(w.net["ports"][1]["upl"], 0)
        f.d[S.dotted(X + "10.102")] = 5; w.poll(); self.assertIsNone(w.net["ports"][1]["down"])


class Search(unittest.TestCase):
    def test_private_and_small_only(self):
        self.assertEqual(str(subnet("192.168.1.7/24")), "192.168.1.0/24")
        for s in ("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "::1/128", "x", None):
            with self.assertRaises(ValueError): subnet(s)

    def test_brand_and_address(self):
        self.assertEqual(engine(ENGINE), ("Netgear", "02:00:00:00:00:03")); self.assertEqual(engine(b""), ("", ""))

    def test_probe(self):
        f = Fake(data()); self.addCleanup(f.s.close); r = probe("127.0.0.1", f.port, (), .5); self.assertEqual((r["brand"], r["snmp"]), ("Netgear", True))

    def test_whole_subnet(self):
        s = Scan(lambda ip: {"ip": ip, "mac": "", "brand": "", "snmp": False, "ports": [80]} if ip.endswith((".2", ".1")) else None, 5000); self.assertTrue(s.start("192.168.9.0/29"))
        while s.on: time.sleep(.01)
        r = s.state({"192.168.9.2": ("NAS", "02:00:00:00:00:09")})
        self.assertEqual((r["done"], r["total"], [(x["ip"], x["known"], x["mac"]) for x in r["found"]]), (6, 6, [("192.168.9.1", "", ""), ("192.168.9.2", "NAS", "02:00:00:00:00:09")]))

    def test_skipped_addresses_are_never_probed(self):
        seen = []; s = Scan(lambda ip: seen.append(ip), 5000); s.start("192.168.9.0/29", ["192.168.9.3", "192.168.77.1", "2001:db8::9"])
        while s.on: time.sleep(.01)
        self.assertEqual(sorted(seen), [f"192.168.9.{i}" for i in (1, 2, 4, 5, 6)])
        self.assertEqual((s.state()["total"], s.state()["skipped"]), (5, ["192.168.9.3"]))

    def test_one_at_a_time_and_stop(self):
        s = Scan(lambda ip: None, 20); s.start("192.168.9.0/24"); self.assertFalse(s.start("192.168.9.0/24")); s.stop(); t = time.time()
        while s.on and time.time() - t < 3: time.sleep(.01)
        self.assertFalse(s.on); self.assertLess(s.done, 20)


if __name__ == "__main__": unittest.main()
