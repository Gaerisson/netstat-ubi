"""Paquets fictifs, pour la démonstration et les tests."""
import random, ipaddress, struct

A, B, GW = "02:00:00:00:00:10", "02:00:00:00:00:20", "02:00:00:00:00:01"
SYN, ACK, PSH, FIN, RST = 2, 16, 8, 1, 4


def mac(t):
    return bytes.fromhex(t.replace(":", ""))


def ip(t):
    return ipaddress.ip_address(t).packed


def total(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def eth(body, kind=0x0800, src=A, dst=GW, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    return mac(dst) + mac(src) + tag + struct.pack("!H", kind) + body


def ip4(src, dst, proto, body, ttl=64, ident=1, frag=0):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, frag, ttl, proto, 0, ip(src), ip(dst))
    return h[:10] + struct.pack("!H", total(h)) + h[12:] + body


def ip6(src, dst, proto, body, hop=64):
    return struct.pack("!IHBB", 0x60000000, len(body), proto, hop) + ip(src) + ip(dst) + body


def tcp(sp, dp, seq=0, ack=0, flags=ACK, body=b"", win=64240, opts=b""):
    opts += b"\1" * (-len(opts) % 4)
    return struct.pack("!HHIIBBHHH", sp, dp, seq & 0xffffffff, ack & 0xffffffff, (5 + len(opts) // 4) << 4, flags, win, 0, 0) + opts + body


def udp(sp, dp, body=b""):
    return struct.pack("!HHHH", sp, dp, 8 + len(body), 0) + body


def name(d):
    return b"".join(bytes([len(x)]) + x.encode() for x in d.split(".") if x) + b"\0"


def dns_q(d, ident=1, kind=1):
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + name(d) + struct.pack("!HH", kind, 1)


def dns_a(d, ident=1, addr=None, code=0, kind=1):
    r = struct.pack("!HHHHHH", ident, 0x8180 | code, 1, 1 if addr else 0, 0, 0) + name(d) + struct.pack("!HH", kind, 1)
    if addr:
        v = ip(addr)
        r += b"\xc0\x0c" + struct.pack("!HHIH", 28 if len(v) == 16 else 1, 1, 300, len(v)) + v
    return r


def hello(host, versions=(0x0304, 0x0303)):
    h = host.encode()
    e = struct.pack("!HHHBH", 0, len(h) + 5, len(h) + 3, 0, len(h)) + h
    v = b"".join(struct.pack("!H", x) for x in versions)
    e += struct.pack("!HHB", 43, len(v) + 1, len(v)) + v
    e += struct.pack("!HHH", 16, 5, 3) + b"\x02h2"
    b = b"\3\3" + bytes(32) + b"\0" + struct.pack("!H", 2) + b"\x13\x01" + b"\1\0" + struct.pack("!H", len(e)) + e
    b = b"\1" + len(b).to_bytes(3, "big") + b
    return b"\x16\3\1" + struct.pack("!H", len(b)) + b


def pcap(rows, order="<", nano=False, link=1):
    """rows : [(temps en µs, octets)] ou [(temps, octets, longueur réelle)]."""
    out = [struct.pack(order + "IHHiIII", 0xa1b23c4d if nano else 0xa1b2c3d4, 2, 4, 0, 0, 262144, link)]
    for t, d, *w in rows:
        f = t % 1000000
        out.append(struct.pack(order + "IIII", t // 1000000, f * 1000 if nano else f, len(d), w[0] if w else len(d)) + d)
    return b"".join(out)


def block(kind, body, order="<"):
    body += b"\0" * (-len(body) % 4)
    n = struct.pack(order + "I", len(body) + 12)
    return struct.pack(order + "I", kind) + n + body + n


def pcapng(rows, order="<", res=6, link=1, extra=b""):
    out = [block(0x0a0d0d0a, struct.pack(order + "IHHq", 0x1a2b3c4d, 1, 0, -1), order),
           block(1, struct.pack(order + "HHI", link, 0, 0) + struct.pack(order + "HHB3x", 9, 1, res) + struct.pack(order + "HH", 0, 0), order), extra]
    for t, d, *w in rows:
        u = t * 10 ** res // 1000000
        out.append(block(6, struct.pack(order + "IIIII", 0, u >> 32, u & 0xffffffff, len(d), w[0] if w else len(d)) + d, order))
    return b"".join(out)


def scene(t0, seconds=60):
    """Une minute d'un réseau inventé, dans un fichier pcapng : ce que la page Paquets sait montrer. `t0` en microsecondes."""
    from .fake import ADDR
    R, rows, port = random.Random(7), [], iter(range(49200, 60000))
    lan, hw = (lambda i: f"192.0.2.{10 + i}"), (lambda i: f"02:00:00:00:01:{i:02x}")

    def put(t, i, body, back=False, kind=0x0800, to=GW):
        rows.append((t0 + int(t * 1e6), eth(body, kind, to if back else hw(i), hw(i) if back else to)))

    def ask(t, i, d, addr=None, code=0, kind=1, mute=False):
        sp, n = next(port), R.randrange(1, 65535)
        for k in range(3 if mute else 1):
            put(t + k * 5, i, ip4(lan(i), "192.0.2.1", 17, udp(sp, 53, dns_q(d, n, kind)), 128))
        if not mute:
            put(t + R.uniform(.002, .03), i, ip4("192.0.2.1", lan(i), 17, udp(53, sp, dns_a(d, n, addr, code, kind))), True)

    def talk(t, i, dst, dp, first, answer, rtt=.018, lose=0, stop=True):
        """Une connexion TCP complète : ouverture, question, réponse découpée en segments, fermeture."""
        sp, x, y = next(port), R.randrange(1 << 31), R.randrange(1 << 31)
        out = lambda t, *a: put(t, i, ip4(lan(i), dst, 6, tcp(sp, dp, *a), 128))
        back = lambda t, *a: put(t, i, ip4(dst, lan(i), 6, tcp(dp, sp, *a), 54), True)
        out(t, x, 0, SYN); back(t + rtt, y, x + 1, SYN | ACK); out(t + rtt + .0004, x + 1, y + 1, ACK)
        out(t + rtt + .001, x + 1, y + 1, PSH | ACK, first)
        t, x, y = t + 2 * rtt + .004, x + 1 + len(first), y + 1
        for k in range(0, len(answer), 1400):
            back(t, y + k, x, ACK, answer[k:k + 1400])
            if R.random() < lose:
                back(t + .22, y + k, x, ACK, answer[k:k + 1400])
            if k // 1400 % 2:
                out(t + .0006, x, y + k + 1400, ACK)
            t += R.uniform(.0004, .05)
        if stop:
            e = y + len(answer)
            back(t + .3, e, x, FIN | ACK); out(t + .301, x, e + 1, FIN | ACK); back(t + .301 + rtt, e + 1, x + 1, ACK)

    def web(t, i, site, size, **k):
        ask(t, i, site, ADDR[site])
        talk(t + .035, i, ADDR[site], 443, hello(site), b"\x16\3\3\0\x7a" + R.randbytes(122) + b"".join(b"\x17\3\3\x05\x73" + R.randbytes(1395) for _ in range(size // 1400)), **k)

    for i in (0, 2, 5, 8):
        put(.1 + i / 9, i, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac(hw(i)) + ip(lan(i)) + bytes(6) + ip("192.0.2.1"), kind=0x0806, to="ff:ff:ff:ff:ff:ff")
        put(.1005 + i / 9, i, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac(GW) + ip("192.0.2.1") + mac(hw(i)) + ip(lan(i)), True, 0x0806)
    for t, i, site, size in ((.4, 0, "github.com", 160_000), (2.2, 2, "www.reddit.com", 240_000), (4.1, 3, "www.instagram.com", 380_000), (6, 0, "api.spotify.com", 90_000), (9, 5, "www.netflix.com", 900_000),
                             (14, 2, "mail.google.com", 120_000), (21, 6, "www.playstation.com", 420_000), (27, 0, "gateway.discord.gg", 40_000), (33, 4, "www.youtube.com", 300_000), (41, 3, "web.whatsapp.com", 60_000)):
        web(t, i, site, size)
    web(11, 1, "cdn.steamstatic.com", 500_000, lose=.09)
    # QUIC, en-tête long puis court : le contenu est chiffré, seules l'adresse et la version se lisent.
    ask(17, 4, "r3.googlevideo.com", ADDR["r3.googlevideo.com"])
    sp, v = next(port), ADDR["r3.googlevideo.com"]
    put(17.04, 4, ip4(lan(4), v, 17, udp(sp, 443, b"\xc3\0\0\0\1\x08" + R.randbytes(8) + b"\0\0\x44\xb0" + R.randbytes(1200)), 128))
    for k in range(260):
        put(17.07 + k * .035, 4, ip4(v, lan(4), 17, udp(443, sp, b"\x4a" + R.randbytes(1230)), 54), True)
    # HTTP en clair : une page de réglage, puis la même avec un mot de passe inventé.
    page = b"<!doctype html><title>Imprimante</title><h1>Niveaux d'encre</h1>" + b"<p>Noir 62 %</p>" * 60
    head = b"HTTP/1.1 200 OK\r\nServer: demo\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n\r\n" % len(page)
    talk(8, 0, lan(7), 80, b"GET /etat.html HTTP/1.1\r\nHost: imprimante.lan\r\nUser-Agent: Demo\r\nAccept: text/html\r\n\r\n", head + page, .002)
    talk(12.5, 0, lan(7), 80, b"GET /reglages HTTP/1.1\r\nHost: imprimante.lan\r\nAuthorization: Basic ZGVtbzpleGVtcGxl\r\n\r\n", head + page, .002)
    # Ce qui ne marche pas : nom inconnu, DNS muet, port fermé, équipement qui ne répond pas.
    for t in (5, 25, 45):
        ask(t, 9, "maj.camera.example", code=3)
    ask(19, 10, "horloge.example", mute=True)
    for t in (7, 22, 37):
        sp, x = next(port), R.randrange(1 << 31)
        put(t, 8, ip4(lan(8), lan(1), 6, tcp(sp, 5432, x, 0, SYN)))
        put(t + .0008, 8, ip4(lan(1), lan(8), 6, tcp(5432, sp, 0, x + 1, RST | ACK)), True)
    for dst, dp in (("198.51.100.23", 8883), ("198.51.100.77", 1883)):
        sp, x = next(port), R.randrange(1 << 31)
        for k in (0, 1, 3, 7):
            put(23 + dp % 7 + k, 13, ip4(lan(13), dst, 6, tcp(sp, dp, x, 0, SYN)))
    # Le quotidien : ping, heure, adresse DHCP, découverte locale, appel vidéo.
    for k in range(seconds // 2):
        echo = struct.pack("!HH", 77, k) + bytes(range(56))
        for back, kind in ((False, 8), (True, 0)):
            m = struct.pack("!BBH", kind, 0, total(struct.pack("!BBH", kind, 0, 0) + echo)) + echo
            put(k * 2 + .5 + back * .0011, 8, ip4(*((lan(8), "192.0.2.1") if not back else ("192.0.2.1", lan(8))), 1, m), back)
    put(3, 11, ip4(lan(11), "203.0.113.250", 17, udp(123, 123, b"\x23" + bytes(39) + struct.pack("!II", t0 // 1_000_000 + 2208988800, 0))))
    put(3.02, 11, ip4("203.0.113.250", lan(11), 17, udp(123, 123, b"\x24\2\6\xec" + bytes(36) + struct.pack("!II", t0 // 1_000_000 + 2208988800, 0)), 54), True)
    for k, (src, dst, kind) in enumerate((("0.0.0.0", "255.255.255.255", 3), ("192.0.2.1", lan(15), 5))):
        op = b"\x63\x82\x53\x63\x35\1" + bytes([kind]) + b"\x0c\x0aAspirateur\x32\4" + ip(lan(15)) + b"\xff"
        body = struct.pack("!BBBBIHH", 1 + k, 1, 6, 0, 0x5150, 0, 0) + bytes(4) + (ip(lan(15)) if k else bytes(4)) + bytes(8) + mac(hw(15)) + bytes(10 + 192) + op
        put(16 + k * .004, 15, ip4(src, dst, 17, udp(68 - k, 67 + k, body)), bool(k), to=GW if k else "ff:ff:ff:ff:ff:ff")
    for t in (1.5, 31.5):
        put(t, 16, ip4(lan(16), "224.0.0.251", 17, udp(5353, 5353, dns_q("_googlecast._tcp.local", 0, 12)), 255), to="01:00:5e:00:00:fb")
    sp = next(port)
    for back in (False, True):
        put(29 + back * .02, 18, ip4(*((lan(18), ADDR["zoom.us"]) if not back else (ADDR["zoom.us"], lan(18))), 17,
                                     udp(*((sp, 3478) if not back else (3478, sp)), struct.pack("!HHI", 0x0101 if back else 1, 0, 0x2112a442) + R.randbytes(12))), back)
    return pcapng(sorted(rows, key=lambda r: r[0]))
