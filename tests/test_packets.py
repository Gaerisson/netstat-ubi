import random, struct, unittest
from demo import packets as P
from app.packets import reader

T = 1_700_000_000_000_000
ROWS = [(T, b"abc"), (T + 1500, b"defgh"), (T + 2_000_001, b"i" * 60, 1500)]


def whole(raw, step=None):
    r, got = reader.Reader(), []
    for i in range(0, len(raw), step or len(raw) or 1):
        got += r.push(raw[i:i + (step or len(raw))])
    r.end()
    return r, got


class Reading(unittest.TestCase):
    def same(self, raw):
        for step in (None, 1, 7):
            r, got = whole(raw, step)
            self.assertEqual([(t, d, w) for _, c, w, t, l, d in got], [(x[0], x[1], x[2] if len(x) > 2 else len(x[1])) for x in ROWS])
            self.assertEqual([raw[o:o + c] for o, c, *_ in got], [x[1] for x in ROWS])
            self.assertFalse(r.cut)

    def test_pcap_both_orders_and_both_precisions(self):
        for o in "<>":
            for n in (False, True):
                self.same(P.pcap(ROWS, o, n))

    def test_pcapng_orders_and_resolutions(self):
        for o in "<>":
            for r in (6, 9):
                self.same(P.pcapng(ROWS, o, r))

    def test_pcapng_unknown_blocks_are_skipped(self):
        self.same(P.pcapng(ROWS, extra=P.block(5, b"x" * 40)))

    def test_link_type_is_given(self):
        for f in (P.pcap, P.pcapng):
            self.assertEqual({g[4] for g in whole(f(ROWS, link=113))[1]}, {113})

    def test_a_file_cut_anywhere_keeps_its_complete_packets(self):
        for raw in (P.pcap(ROWS), P.pcapng(ROWS)):
            n = 0
            for i in range(len(raw)):
                try:
                    r, got = whole(raw[:i])
                except reader.Bad:
                    self.assertLess(i, 28)
                    continue
                self.assertGreaterEqual(len(got), n)
                n = len(got)
            self.assertEqual(n, 2)
            self.assertTrue(r.cut)

    def test_unknown_or_empty_file(self):
        for raw in (b"", b"PK\3\4" + bytes(40), b"GET / HTTP/1.1\r\n\r\n" * 3):
            with self.assertRaises(reader.Bad):
                whole(raw)

    def test_a_huge_length_is_refused_without_waiting_for_it(self):
        raw = P.pcap(ROWS[:1]) + struct.pack("<IIII", 1, 0, 0x7fffffff, 0x7fffffff) + b"x" * 50
        r, got = whole(raw)
        self.assertEqual((len(got), r.cut), (1, True))
        r, got = whole(P.pcapng(ROWS[:1]) + struct.pack("<II", 6, 0x7ffffff0) + b"x" * 50)
        self.assertEqual((len(got), r.cut), (1, True))

    def test_random_changes_never_break_the_reader(self):
        g = random.Random(5)
        for raw in (P.pcap(ROWS * 5), P.pcapng(ROWS * 5)):
            for _ in range(1500):
                b = bytearray(raw)
                for _ in range(g.randint(1, 6)):
                    b[g.randrange(len(b))] = g.randrange(256)
                try:
                    whole(bytes(b), g.choice((None, 13)))
                except reader.Bad:
                    pass


from app.packets import decode as D

V4 = ("192.168.0.12", "192.0.2.7")


def t4(*a, **k):
    return P.eth(P.ip4(*V4, 6, P.tcp(*a, **k)))


def u4(sp, dp, body):
    return P.eth(P.ip4(*V4, 17, P.udp(sp, dp, body)))


DHCP = (b"\1\1\6\0" + b"\0\0\0\7" + bytes(20) + P.mac(P.A) + bytes(10) + bytes(192) + b"\x63\x82\x53\x63"
        + b"\x35\1\3" + b"\x32\4" + P.ip("192.168.0.50") + b"\x0c\5tv-01" + b"\xff")
STUN = b"\1\1\0\x0c\x21\x12\xa4\x42" + bytes(12) + b"\0\x20\0\x08\0\1" + struct.pack("!H", 5000 ^ 0x2112) + bytes(a ^ b for a, b in zip(P.ip("198.51.100.4"), b"\x21\x12\xa4\x42"))
ALL = {
    "arp": P.eth(b"\0\1\x08\0\6\4\0\1" + P.mac(P.A) + P.ip("192.168.0.12") + bytes(6) + P.ip("192.168.0.1"), 0x0806),
    "tcp": t4(50000, 443, 100, 200, P.SYN, opts=b"\2\4\5\xb4\1\3\3\7"),
    "tls": t4(50000, 443, 1, 1, P.ACK, P.hello("www.exemple.test")),
    "http": t4(50000, 80, 1, 1, P.ACK, b"GET /a HTTP/1.1\r\nHost: exemple.test\r\n\r\n"),
    "dns": u4(50000, 53, P.dns_q("exemple.test")),
    "mdns": u4(5353, 5353, P.dns_q("_http._tcp.local", kind=12)),
    "dhcp": u4(68, 67, DHCP),
    "ntp": u4(123, 123, b"\x23\2" + bytes(38) + struct.pack("!II", 2208988800 + 1700000000, 0)),
    "ssdp": u4(50000, 1900, b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"),
    "stun": u4(50000, 3478, STUN),
    "quic": u4(50000, 443, b"\xc3\0\0\0\1" + bytes(40)),
    "icmp": P.eth(P.ip4(*V4, 1, b"\3\3\0\0" + bytes(4))),
    "udp": u4(50000, 9999, b"zzz"),
}
INFO = {"arp": "Who has 192.168.0.1?", "tcp": "SYN", "tls": "Client Hello www.exemple.test", "http": "GET /a HTTP/1.1", "dns": "A? exemple.test",
        "mdns": "PTR? _http._tcp.local", "dhcp": "Request 192.168.0.50 tv-01", "ntp": "NTPv4 client", "ssdp": "M-SEARCH * HTTP/1.1",
        "stun": "Binding success", "quic": "QUIC", "icmp": "Destination unreachable (port)", "udp": "3 o"}


def fields(d, layer, link=1):
    return {f[0]: f for x in D.detail(d, link)["layers"] if x["name"] == layer for f in x["fields"]}


class Decoding(unittest.TestCase):
    def test_each_protocol_has_its_line(self):
        for k, d in ALL.items():
            r = D.line(d)
            self.assertEqual((r["proto"], r["info"]), (k, INFO[k]))
            self.assertEqual(r["src"], "192.168.0.12")

    def test_every_field_points_to_its_own_bytes(self):
        d = ALL["tcp"]
        for layer, k, v, raw in (("Ethernet II", "src", P.A, P.mac(P.A)), ("IPv4", "dst", V4[1], P.ip(V4[1])), ("IPv4", "ttl", 64, b"@"),
                                 ("TCP", "dport", 443, b"\1\xbb"), ("TCP", "seq", 100, b"\0\0\0d"), ("TCP", "flags", "SYN", b"\2"),
                                 ("TCP", "mss", 1460, b"\2\4\5\xb4"), ("TCP", "wscale", 128, b"\3\3\7")):
            f = fields(d, layer)[k]
            self.assertEqual((f[1], d[f[2]:f[3]]), (v, raw))
        f = fields(ALL["tls"], "TLS Handshake")
        self.assertEqual(ALL["tls"][f["sni"][2]:f["sni"][3]], b"www.exemple.test")
        self.assertEqual((f["versions"][1], f["alpn"][1]), ("TLS 1.3, TLS 1.2", "h2"))

    def test_application_details(self):
        self.assertEqual(fields(ALL["http"], "HTTP")["=Host"][1], "exemple.test")
        self.assertEqual(fields(ALL["dns"], "DNS")["question"][1], "A exemple.test")
        self.assertEqual(fields(ALL["dhcp"], "DHCP")["wanted"][1], "192.168.0.50")
        self.assertEqual(fields(ALL["ntp"], "NTP")["clock"][1], "2023-11-14 22:13:20 UTC")
        self.assertEqual(fields(ALL["stun"], "STUN")["mapped"][1], "198.51.100.4:5000")
        self.assertEqual(fields(ALL["arp"], "ARP")["dst"][1], "192.168.0.1")

    def test_dns_answers_and_errors(self):
        self.assertEqual(D.line(u4(53, 5000, P.dns_a("exemple.test", addr="192.0.2.9")))["info"], "A? exemple.test → 192.0.2.9")
        self.assertEqual(D.line(u4(53, 5000, P.dns_a("rien.test", code=3)))["info"], "A? rien.test → NXDOMAIN")
        q = P.dns_q("exemple.test")
        self.assertEqual(D.line(t4(5000, 53, 1, 1, P.ACK, struct.pack("!H", len(q)) + q))["info"], "A? exemple.test")

    def test_a_dns_name_that_loops_ends(self):
        self.assertIsNone(D.dns(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\0\1\0\1"))

    def test_other_ways_to_reach_ip(self):
        body = P.ip4(*V4, 17, P.udp(5000, 53, P.dns_q("exemple.test")))
        six = P.ip6("2001:db8::1", "2001:db8::2", 17, P.udp(5000, 53, P.dns_q("exemple.test")))
        for d, link in ((P.eth(body, vlan=30), 1), (body, 101), (six, 101), (six, 229), (P.eth(six, 0x86dd), 1),
                        (bytes(14) + b"\x08\0" + body, 113), (b"\x08\0" + bytes(18) + body, 276), (bytes(4) + body, 0)):
            r = D.line(d, link)
            self.assertEqual((r["proto"], r["info"], r["dp"]), ("dns", "A? exemple.test", 53))
        self.assertEqual(fields(P.eth(body, vlan=30), "VLAN")["vlan"][1], 30)

    def test_ipv6_extension_headers_are_crossed(self):
        d = P.ip6("2001:db8::1", "2001:db8::2", 0, b"\x3a\0\1\4\0\0\0\0" + b"\x80\0\0\0\0\1\0\2")
        self.assertEqual(D.line(d, 101)["info"], "Echo request")

    def test_ethernet_padding_is_not_data(self):
        self.assertEqual(D.brief(t4(1, 2, flags=P.ACK) + bytes(6)).size, 0)

    def test_a_packet_shortened_by_the_capture_keeps_its_real_size(self):
        d = t4(1, 2, body=b"z" * 1000)
        b = D.brief(d[:100], 1, len(d))
        self.assertEqual((b.size, b.end - b.off), (1000, 46))

    def test_later_fragments_have_no_port(self):
        b = D.brief(P.eth(P.ip4(*V4, 17, b"\0\x35\0\x35zz", frag=100)))
        self.assertEqual((b.l4, b.sp, b.dp), ("frag", 0, 0))

    def test_unknown_things_are_named_not_guessed(self):
        self.assertEqual(D.line(P.eth(b"xx", 0x88cc))["info"], "0x88cc")
        self.assertEqual(D.line(b"zz", 105)["info"], "link 105")
        self.assertEqual(D.line(P.eth(P.ip4(*V4, 47, b"zz")))["info"], "GRE")

    def test_text_never_carries_a_control_character(self):
        d = t4(5000, 80, 1, 1, P.ACK, b"GET /\x1b[31m\x00 HTTP/1.1\r\nA: \x07\r\n\r\n")
        self.assertEqual(D.line(d)["info"], "GET /.[31m. HTTP/1.1")

    def test_cut_or_changed_packets_never_break_the_decoder(self):
        g = random.Random(9)
        for d in ALL.values():
            seen = [d[:i] for i in range(len(d))]
            for _ in range(400):
                b = bytearray(d)
                for _ in range(g.randint(1, 5)):
                    b[g.randrange(len(b))] = g.randrange(256)
                seen.append(bytes(b))
            for x in seen:
                for link in (1, 101, 113, 276, 0, 105):
                    D.line(x, link)
                for y in D.detail(x)["layers"]:
                    for f in y["fields"]:
                        self.assertTrue(0 <= f[2] <= f[3] <= len(x), (y["name"], f))


from app.packets import filter as F, flows as W

C, S, NS = "192.168.0.12", "192.0.2.7", "192.168.0.1"


def tcpd(src, dst, sp, dp, seq, ack, flags, body=b""):
    return P.eth(P.ip4(src, dst, 6, P.tcp(sp, dp, seq, ack, flags, body)))


def udpd(src, dst, sp, dp, body=b""):
    return P.eth(P.ip4(src, dst, 17, P.udp(sp, dp, body)))


def session(t=T, sp=50000, dp=443, data=b"", reply=b"", c=C, s=S):
    r = [(t, tcpd(c, s, sp, dp, 100, 0, P.SYN)), (t + 20000, tcpd(s, c, dp, sp, 900, 101, P.SYN | P.ACK)), (t + 20100, tcpd(c, s, sp, dp, 101, 901, P.ACK))]
    if data:
        r.append((t + 21000, tcpd(c, s, sp, dp, 101, 901, P.ACK | P.PSH, data)))
    if reply:
        r.append((t + 41000, tcpd(s, c, dp, sp, 901, 101 + len(data), P.ACK | P.PSH, reply)))
    return r


def book(rows, **k):
    b = W.Book(**k)
    b.log = [b.add(D.brief(d, 1, len(d)), d, len(d), t) for t, d in rows]
    return b


def kinds(b):
    return [(p["kind"], p["count"]) for p in b.points()]


class Flows(unittest.TestCase):
    def test_a_connection_has_two_ways_a_delay_and_a_name(self):
        rows = session(data=P.hello("www.exemple.test"), reply=b"\x17\3\3\0\4zzzz")
        b = book(rows)
        self.assertEqual(len(b.flows), 1)
        f = b.public(b.flows[0])
        self.assertEqual((f["a"], f["b"], f["sp"], f["dp"], f["proto"], f["name"], f["n"], f["n2"], f["rtt"]), (C, S, 50000, 443, "tls", "www.exemple.test", 3, 2, 20.0))
        self.assertEqual(f["v"], sum(len(rows[i][1]) for i in (0, 2, 3)))
        self.assertEqual([x[1] & W.BACK for x in b.log], [0, W.BACK, 0, 0, W.BACK])

    def test_a_hello_split_in_two_still_gives_its_name(self):
        h = P.hello("www.exemple.test")
        rows = session(data=h[:60]) + [(T + 22000, tcpd(C, S, 50000, 443, 161, 901, P.ACK, h[60:]))]
        self.assertEqual(book(rows).flows[0].name, "www.exemple.test")

    def test_a_capture_started_late_finds_the_client_and_accuses_nobody(self):
        b = book([(T, tcpd(S, C, 443, 50000, 5, 5, P.ACK, b"\x17\3\3\0\1z")), (T + 9000000, tcpd(C, S, 50000, 443, 5, 11, P.ACK | P.RST))])
        self.assertEqual((b.flows[0].a, b.flows[0].dp), (C, 443))
        self.assertEqual(b.points(), [])

    def test_refused_and_unanswered(self):
        r = [(T + i * 10, tcpd(C, S, 50000 + i, 81, 1, 0, P.SYN)) for i in range(3)] + [(T + 100 + i, tcpd(S, C, 81, 50000 + i, 0, 2, P.RST | P.ACK)) for i in range(3)]
        r += [(T, tcpd(C, "192.0.2.8", 50010, 82, 1, 0, P.SYN)), (T + 1000000, tcpd(C, "192.0.2.8", 50010, 82, 1, 0, P.SYN))]
        self.assertEqual(kinds(book(r)), [("refused", 3)])
        self.assertEqual(kinds(book(r + [(T + 9000000, udpd(C, S, 1, 2))])), [("refused", 3), ("unanswered", 1)])

    def test_the_same_ports_used_again_are_another_connection(self):
        b = book(session() + session(T + 5000000))
        self.assertEqual(len(b.flows), 2)

    def test_repeated_data_is_counted_but_not_keepalives(self):
        r = session(data=b"a" * 100)
        r += [(T + 50000 + i, tcpd(C, S, 50000, 443, 101, 901, P.ACK, b"a" * 100)) for i in range(4)]
        r += [(T + 60000, tcpd(C, S, 50000, 443, 200, 901, P.ACK, b"\0")), (T + 60001, tcpd(C, S, 50000, 443, 200, 901, P.ACK))]
        b = book(r)
        self.assertEqual((b.flows[0].lost, kinds(b)), (4, [("lost", 4)]))
        self.assertEqual([bool(x[1] & W.AGAIN) for x in b.log], [False] * 4 + [True] * 4 + [False] * 2)

    def test_sequence_numbers_may_wrap(self):
        top = 2 ** 32 - 50
        b = book([(T, tcpd(C, S, 5000, 80, top, 1, P.ACK, b"a" * 100)), (T + 1, tcpd(C, S, 5000, 80, 50, 1, P.ACK, b"b" * 100))])
        self.assertEqual(b.flows[0].lost, 0)

    def test_dns_errors_silence_and_names(self):
        r = [(T, udpd(C, NS, 5001, 53, P.dns_q("exemple.test", 1))), (T + 9000, udpd(NS, C, 53, 5001, P.dns_a("exemple.test", 1, S))),
             (T, udpd(C, NS, 5002, 53, P.dns_q("rien.test", 2))), (T + 100, udpd(NS, C, 53, 5002, P.dns_a("rien.test", 2, code=3))),
             (T, udpd(C, NS, 5003, 53, P.dns_q("muet.test", 3)))] + session(T + 4000000)
        b = book(r)
        self.assertEqual([(p["kind"], p["text"]) for p in b.points()], [("dnserr", "rien.test"), ("dnsmute", "muet.test")])
        self.assertEqual(b.public(b.flows[-1])["name"], "exemple.test")

    def test_clear_passwords_are_flagged_and_never_repeated(self):
        web = b"GET / HTTP/1.1\r\nHost: exemple.test\r\nAuthorization: Basic c2VjcmV0OnNlY3JldA==\r\n\r\n"
        b = book(session(dp=80, data=web) + session(sp=50001, dp=21, data=b"PASS secret\r\n") + session(sp=50002, dp=143, data=b"a1 LOGIN moi secret\r\n")
                 + session(sp=50003, dp=25, data=b"AUTH PLAIN AHNlY3JldA==\r\n"))
        self.assertEqual(kinds(b), [("clear", 1)] * 4)
        out = repr(b.points()) + repr([b.public(f) for f in b.flows])
        for x in ("secret", "c2Vj", "AHNl"):
            self.assertNotIn(x, out)

    def test_too_many_flows_share_a_last_one(self):
        b = book([(T, udpd(C, S, 1000 + i, 9999)) for i in range(30)], cap=10)
        self.assertEqual((len(b.flows), b.full, b.flows[-1].n), (11, True, 20))

    def test_arp_and_strange_packets_have_a_flow_too(self):
        b = book([(T, ALL["arp"]), (T, b"zz")])
        self.assertEqual([x[0] for x in b.log], [0, 1])


class Follow(unittest.TestCase):
    def rows(self, *r):
        return [(d, s, x, False) for d, s, x in r]

    def test_order_is_restored_and_repeats_dropped(self):
        r = W.follow(self.rows((0, 10, b"un "), (0, 16, b"trois "), (0, 13, b"d2 "), (0, 13, b"d2 "), (1, 50, b"ok"), (0, 22, b"fin")), True)
        self.assertEqual([(p["back"], p["text"]) for p in r["parts"]], [(False, "un d2 trois "), (True, "ok"), (False, "fin")])
        self.assertEqual((r["missing"], r["cut"]), (0, False))

    def test_a_hole_is_told(self):
        r = W.follow(self.rows((0, 10, b"abc"), (0, 20, b"xyz")), True)
        self.assertEqual([p.get("gap") or p["text"] for p in r["parts"]], ["abc", 7, "xyz"])
        self.assertEqual(r["missing"], 7)

    def test_limit_and_control_characters(self):
        r = W.follow(self.rows((0, 1, b"\x1b[0m\r\nok\x00")), True)
        self.assertEqual(r["parts"][0]["text"], ".[0m\nok.")
        r = W.follow(self.rows(*[(0, i * 1000, b"a" * 1000) for i in range(500)]), True)
        self.assertTrue(r["cut"])
        self.assertEqual(sum(len(p["text"]) for p in r["parts"]), W.MOST)

    def test_messages_without_order(self):
        self.assertEqual(len(W.follow(self.rows((0, 0, b"a"), (1, 0, b"b"), (0, 0, b"a")), False)["parts"]), 3)


class Filter(unittest.TestCase):
    def setUp(self):
        self.b = book(session(data=P.hello("www.exemple.test")) + [(T, udpd(C, NS, 5001, 53, P.dns_q("exemple.test")))] + [(T, ALL["arp"])])

    def got(self, t):
        f = F.Filter(t, lambda i: "Télé salon" if i == C else "")
        return [x.id for x in self.b.flows if f.flow(self.b, x)]

    def test_terms(self):
        for t, want in (("", [0, 1, 2]), ("ip:192.0.2.7", [0]), ("ip:192.0.2.0/24", [0]), ("port:53", [1]), ("proto:dns", [1]), ("proto:tcp", [0]), ("sni:exemple", [0, 1]),
                        ("-proto:arp", [0, 1]), ("ip:192.168.0.12 -port:443 -proto:arp", [1]), ("télé", [0, 1, 2]), ("www", [0]), ('"Télé salon" proto:arp', [2]), ("port:x", [])):
            self.assertEqual(self.got(t), want, t)

    def test_packet_terms(self):
        f = F.Filter("is:retrans -is:rst")
        self.assertEqual([f.packet(x) for x in (0, W.AGAIN, W.AGAIN | W.RESET)], [False, True, False])
        self.assertTrue(F.Filter("proto:dns").packet(0))


class Scene(unittest.TestCase):
    """La capture de la démonstration montre au moins une fois chaque cas que la page sait signaler."""

    def test_every_case_is_there(self):
        import io, tempfile
        from app.packets.capture import Capture
        d = P.scene(1_700_000_000_000_000)
        self.assertEqual(d, P.scene(1_700_000_000_000_000))
        with tempfile.TemporaryDirectory() as t:
            c = Capture(t)
            c.open(io.BytesIO(d).read, len(d), False, "scene.pcapng")
            s, f = c.state(), c.flows("")
            c.clear()
        self.assertEqual((s["state"], s["why"], s["name"]), ("done", "open", "scene.pcapng"))
        self.assertGreater(s["n"], 1500)
        self.assertEqual({p["kind"] for p in f["points"]}, {"refused", "unanswered", "lost", "clear", "dnserr", "dnsmute"})
        self.assertLessEqual({"tls", "http", "dns", "arp", "dhcp", "mdns", "icmp", "ntp", "quic", "stun", "tcp"}, {p["proto"] for p in s["protos"]})
