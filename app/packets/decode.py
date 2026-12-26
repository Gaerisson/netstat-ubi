"""Décodage d'un paquet : résumé rapide, ligne de liste, détail couche par couche."""
import datetime, struct
from socket import AF_INET, AF_INET6, inet_ntop
from typing import NamedTuple

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
LOST = (struct.error, IndexError, ValueError, OverflowError)
UDP = {53: "dns", 5353: "mdns", 5355: "llmnr", 67: "dhcp", 68: "dhcp", 546: "dhcpv6", 547: "dhcpv6", 123: "ntp", 1900: "ssdp",
       161: "snmp", 162: "snmp", 514: "syslog", 5514: "syslog", 137: "netbios", 138: "netbios", 51820: "wireguard"}
METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"CONN", b"HTTP", b"M-SE", b"NOTI")
RR = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG",
      47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"}
RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
ICMP4 = {0: "Echo reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect", 8: "Echo request", 11: "Time exceeded", 12: "Parameter problem"}
UNREACH = {0: "network", 1: "host", 2: "protocol", 3: "port", 4: "fragmentation needed", 9: "network prohibited", 10: "host prohibited", 13: "prohibited"}
ICMP6 = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem", 128: "Echo request", 129: "Echo reply",
         130: "Multicast query", 131: "Multicast report", 133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
         136: "Neighbor advertisement", 137: "Redirect", 143: "Multicast report v2"}
DHCP = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
TLSV = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
RECORD = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data"}
SHAKE = {0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 8: "Encrypted Extensions", 11: "Certificate",
         12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished"}
NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 112: "VRRP", 132: "SCTP"}
u16, u32, u64 = struct.Struct("!H").unpack_from, struct.Struct("!I").unpack_from, struct.Struct("!Q").unpack_from


class Brief(NamedTuple):
    proto: str        # protocole le plus haut reconnu
    l4: str           # tcp, udp, icmp, arp, frag, ip ou other
    src: str
    dst: str
    sp: int = 0
    dp: int = 0
    flags: int = 0
    seq: int = 0
    ack: int = 0
    off: int = 0      # début des données
    end: int = 0      # fin des données présentes dans la capture
    size: int = 0     # taille réelle des données, même si la capture les a coupées


def text(b, n=200):
    """Texte affichable : jamais de caractère de commande."""
    t = bytes(b[:n]).decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "." for c in t)


def mac(b):
    if len(b) < 6:
        raise ValueError
    return bytes(b[:6]).hex(":")


def v4(b):
    return inet_ntop(AF_INET, bytes(b))


def v6(b):
    return inet_ntop(AF_INET6, bytes(b))


def base(d, link):
    """(type Ethernet, début de la couche réseau)."""
    if link == 1:
        kind, at = u16(d, 12)[0], 14
    elif link in (12, 14, 101, 228, 229):
        return (0x86dd if d[0] >> 4 == 6 else 0x0800), 0
    elif link == 113:
        kind, at = u16(d, 14)[0], 16
    elif link == 276:
        kind, at = u16(d, 0)[0], 20
    elif link in (0, 108):
        return (0x86dd if d[4] >> 4 == 6 else 0x0800), 4
    else:
        return 0, 0
    for _ in range(3):
        if kind not in (0x8100, 0x88a8):
            break
        kind, at = u16(d, at + 2)[0], at + 4
    return kind, at


def quic(p):
    return len(p) > 6 and p[0] & 0xc0 == 0xc0 and (p[1:5] in (b"\0\0\0\1", b"\x6b\x33\x43\xcf") or p[1:4] == b"\xff\0\0")


def stun(p):
    return len(p) >= 20 and p[0] < 2 and p[4:8] == b"\x21\x12\xa4\x42"


def app(l4, sp, dp, p):
    """Protocole d'application, d'après le contenu puis le port."""
    if l4 == "udp":
        k = UDP.get(dp) or UDP.get(sp)
        if k:
            return k
        return "quic" if quic(p) else "stun" if stun(p) else "udp"
    if p:
        if 20 <= p[0] <= 23 and p[1:2] == b"\3":
            return "tls"
        if p[:4] in METHODS:
            return "http"
        if sp == 53 or dp == 53:
            return "dns"
    return "tcp"


def ip(d, at, kind):
    """(protocole, source, destination, début, fin annoncée, fragment suivant)."""
    if kind == 0x0800:
        h = (d[at] & 15) * 4
        if d[at] >> 4 != 4 or h < 20:
            raise ValueError
        n = u16(d, at + 2)[0]
        return d[at + 9], v4(d[at + 12:at + 16]), v4(d[at + 16:at + 20]), at + h, at + n if n >= h else 0, bool(u16(d, at + 6)[0] & 0x1fff)
    if d[at] >> 4 != 6:
        raise ValueError
    n, p, src, dst = u16(d, at + 4)[0], d[at + 6], v6(d[at + 8:at + 24]), v6(d[at + 24:at + 40])
    end, at, frag = at + 40 + n if n else 0, at + 40, False
    for _ in range(8):
        if p in (0, 43, 60, 135):
            p, at = d[at], at + 8 + d[at + 1] * 8
        elif p == 44:
            frag = frag or bool(u16(d, at + 2)[0] & 0xfff8)
            p, at = d[at], at + 8
        else:
            break
    return p, src, dst, at, end, frag


def brief(d, link=1, wire=0):
    try:
        kind, at = base(d, link)
        if kind == 0x0806:
            return Brief("arp", "arp", v4(d[at + 14:at + 18]), v4(d[at + 24:at + 28]))
        if kind not in (0x0800, 0x86dd):
            return Brief("other", "other", mac(d[6:12]) if link == 1 else "", mac(d) if link == 1 else "")
        p, src, dst, at, end, frag = ip(d, at, kind)
    except LOST:
        return Brief("other", "other", "", "")
    real = end or max(wire, len(d))
    end = min(real, len(d))
    if frag:
        return Brief("frag", "frag", src, dst, off=at, end=max(at, end), size=max(0, real - at))
    try:
        if p == 6:
            sp, dp, seq, ack, o, fl = struct.unpack_from("!HHIIBB", d, at)
            off = at + max(20, (o >> 4) * 4)
            return Brief(app("tcp", sp, dp, d[off:end]), "tcp", src, dst, sp, dp, fl, seq, ack, min(off, end), end, max(0, real - off))
        if p == 17:
            sp, dp = struct.unpack_from("!HH", d, at)
            off = min(at + 8, end)
            return Brief(app("udp", sp, dp, d[off:end]), "udp", src, dst, sp, dp, 0, 0, 0, off, end, max(0, real - at - 8))
    except LOST:
        return Brief("tcp" if p == 6 else "udp", "ip", src, dst)
    n = "icmp" if p in (1, 58) else "ip"
    return Brief(n, n, src, dst, off=min(at, end), end=end, size=max(0, real - at))


# --- Protocoles d'application -------------------------------------------------

def host(d, at):
    """Nom DNS à cette place : (nom, place suivante). Les renvois sont comptés, sans boucle possible."""
    out, after, jumps, size = [], None, 0, 0
    while True:
        n = d[at]
        if n >= 192:
            after = after or at + 2
            at = u16(d, at)[0] & 0x3fff
            jumps += 1
            if jumps > 16:
                raise ValueError
            continue
        at += 1
        if not n:
            return ".".join(out) or ".", after or at
        size += n + 1
        if n > 63 or size > 255 or at + n > len(d):
            raise ValueError
        out.append(text(d[at:at + n]))
        at += n


def dns(d):
    """Message DNS, ou None. Les réponses illisibles sont laissées de côté."""
    try:
        i, f, nq, na, _, _ = struct.unpack_from("!HHHHHH", d, 0)
        r, at = {"id": i, "qr": f >> 15, "code": f & 15, "flags": f, "q": [], "an": []}, 12
        for _ in range(min(nq, 8)):
            n, z = host(d, at)
            r["q"].append((n, u16(d, z)[0], at, z + 4))
            at = z + 4
    except LOST:
        return None
    try:
        for _ in range(min(na, 64)):
            n, z = host(d, at)
            k, _, ttl, size = struct.unpack_from("!HHIH", d, z)
            z += 10
            if z + size > len(d):
                break
            r["an"].append((n, k, ttl, rdata(d, k, z, size), at, z + size))
            at = z + size
    except LOST:
        pass
    return r


def rdata(d, k, at, n):
    try:
        if k == 1 and n == 4:
            return v4(d[at:at + 4])
        if k == 28 and n == 16:
            return v6(d[at:at + 16])
        if k in (2, 5, 12):
            return host(d, at)[0]
        if k == 15:
            return f"{u16(d, at)[0]} {host(d, at + 2)[0]}"
        if k == 33:
            return f"{host(d, at + 6)[0]}:{u16(d, at + 4)[0]}"
        if k == 16:
            return text(d[at + 1:at + n])
    except LOST:
        pass
    return f"{n} o"


def message(b, p):
    """Octets du message DNS : sur TCP, la longueur passe devant."""
    return p[2:] if b.l4 == "tcp" else p


def client(d):
    """Client Hello : {name, versions, alpn, whole}, même incomplet ; None si ce n'en est pas un."""
    if len(d) < 6 or d[0] != 22 or d[1] != 3 or d[5] != 1:
        return None
    r = {"name": "", "versions": [], "alpn": [], "at": None, "whole": False}
    try:
        stop = 9 + int.from_bytes(d[6:9], "big")
        at = 9 + 34
        at += 1 + d[at]
        at += 2 + u16(d, at)[0]
        at += 1 + d[at]
        at += 2
        for _ in range(64):
            if at >= stop:
                break
            k, n = struct.unpack_from("!HH", d, at)
            at += 4
            if k == 0 and at + n <= len(d):
                m = u16(d, at + 3)[0]
                r["name"], r["at"] = text(d[at + 5:at + 5 + min(m, n)], 255).lower(), (at + 5, at + 5 + min(m, n))
            elif k == 43:
                r["versions"] = [u16(d, x)[0] for x in range(at + 1, at + 1 + min(d[at], 64) // 2 * 2, 2)]
            elif k == 16:
                x = at + 2
                while x < min(at + n, len(d)) and len(r["alpn"]) < 8:
                    r["alpn"].append(text(d[x + 1:x + 1 + d[x]], 40))
                    x += 1 + d[x]
            at += n
        r["whole"] = at >= stop
    except LOST:
        pass
    return r


def server(d):
    """Version choisie par le serveur, ou None."""
    if len(d) < 6 or d[0] != 22 or d[5] != 2:
        return None
    v = 0
    try:
        v = u16(d, 9)[0]
        at = 9 + 34
        at += 1 + d[at] + 3
        stop = at + 2 + u16(d, at)[0]
        at += 2
        for _ in range(64):
            if at >= stop:
                break
            k, n = struct.unpack_from("!HH", d, at)
            if k == 43:
                v = u16(d, at + 4)[0]
            at += 4 + n
    except LOST:
        pass
    return v


def records(d):
    """Enregistrements TLS : [(type, version, début, fin)]."""
    out, at = [], 0
    while at + 5 <= len(d) and len(out) < 32 and 20 <= d[at] <= 23 and d[at + 1] == 3:
        n = u16(d, at + 3)[0]
        out.append((d[at], u16(d, at + 1)[0], at, min(len(d), at + 5 + n)))
        at += 5 + n
    return out


def shake(d, at, clear=True):
    """Nom d'un message de négociation ; chiffré, son type ne veut rien dire."""
    n = int.from_bytes(d[at + 6:at + 9], "big") if at + 9 <= len(d) else 1 << 24
    return SHAKE.get(d[at + 5], "Handshake") if at + 5 < len(d) and n < 1 << 17 else "Encrypted Handshake"


def heads(d):
    """Lignes d'un en-tête HTTP : [(texte, début, fin)]."""
    out, at = [], 0
    while at < len(d) and len(out) < 64:
        z = d.find(b"\n", at)
        z = len(d) if z < 0 else z
        t = d[at:z].rstrip(b"\r")
        if not t:
            break
        out.append((text(t, 500), at, at + len(t)))
        at = z + 1
    return out


def lease(d):
    """Message DHCP : (type, options {code: (octets, début, fin)})."""
    o, at = {}, 240
    if d[236:240] != b"\x63\x82\x53\x63":
        return "BOOTP", o
    while at + 1 < len(d) and d[at] != 255 and len(o) < 64:
        if not d[at]:
            at += 1
            continue
        n = d[at + 1]
        o[d[at]] = (d[at + 2:at + 2 + n], at, min(len(d), at + 2 + n))
        at += 2 + n
    k = o.get(53, (b"\0",))[0]
    return DHCP.get(k[0] if k else 0, "DHCP"), o


def asked(m):
    return " ".join(f"{RR.get(k, k)}? {n}" for n, k, *_ in m["q"][:2])


def letters(f):
    return " ".join(n for n, v in (("SYN", 2), ("FIN", 1), ("RST", 4), ("PSH", 8), ("ACK", 16), ("URG", 32)) if f & v)


def info(b, d, link=1):
    """Texte court et technique d'un paquet."""
    p, k = d[b.off:b.end], b.proto
    if b.l4 == "arp":
        at = base(d, link)[1]
        return f"Who has {b.dst}?" if d[at + 7] == 1 else f"{b.src} is at {mac(d[at + 8:at + 14])}"
    if b.l4 == "other":
        return f"0x{base(d, link)[0]:04x}" if link in (1, 113, 276) else f"link {link}"
    if k in ("dns", "mdns", "llmnr"):
        m = dns(message(b, p))
        if m:
            if not m["qr"]:
                return asked(m)
            r = ", ".join(str(a[3]) for a in m["an"][:4])
            return f"{asked(m) or 'Answer'} → {RCODE.get(m['code'], m['code']) if m['code'] else r or 'NOERROR'}"
    if k == "tls":
        out = []
        for t, v, at, z in records(p):
            if t == 22:
                c = client(p[at:])
                s = server(p[at:])
                out.append("Client Hello" + (f" {c['name']}" if c["name"] else "") if c else shake(p, at) + (f" {TLSV.get(s, '')}" if s else ""))
            else:
                out.append(RECORD[t])
        return ", ".join(dict.fromkeys(out)) or f"TLS {b.size} o"
    if k in ("http", "ssdp"):
        h = heads(p)
        if h and p[:4] in METHODS:
            return h[0][0]
    if k == "dhcp" and len(p) >= 240:
        t, o = lease(p)
        n = text(o[12][0]) if 12 in o else ""
        return " ".join(x for x in (t, v4(p[16:20]) if t in ("Offer", "ACK") else v4(o[50][0]) if 50 in o and len(o[50][0]) == 4 else "", n) if x)
    if k == "ntp" and p:
        return f"NTPv{p[0] >> 3 & 7} {['', 'active', 'passive', 'client', 'server', 'broadcast', 'control', 'private'][p[0] & 7]}"
    if k == "stun" and len(p) >= 2:
        return stunned(p)
    if k == "quic":
        return "QUIC"
    if k == "icmp" and len(p) >= 2:
        six = ":" in b.src
        n = (ICMP6 if six else ICMP4).get(p[0], f"type {p[0]}")
        return n + (f" ({UNREACH.get(p[1], p[1])})" if p[0] == 3 and not six else "")
    if b.l4 == "tcp":
        return f"{letters(b.flags)}{f' {b.size} o' if b.size else ''}"
    if b.l4 == "ip":
        at = base(d, link)
        return NAMES.get(ip(d, at[1], at[0])[0], "IP")
    return "Fragment" if b.l4 == "frag" else f"{b.size} o"


def stunned(p):
    t = u16(p, 0)[0]
    return ("Binding " if t & 0xf == 1 else f"0x{t:04x} ") + {0: "request", 0x10: "indication", 0x100: "success", 0x110: "error"}[t & 0x110]


def line(d, link=1, wire=0):
    b = brief(d, link, wire)
    try:
        t = info(b, d, link)
    except LOST + (KeyError,):
        t = ""
    return {"proto": b.proto, "src": b.src, "dst": b.dst, "sp": b.sp, "dp": b.dp, "info": t}


# --- Détail -------------------------------------------------------------------

class Sheet:
    def __init__(self, d):
        self.d, self.layers = d, []

    def open(self, name, at, end=None):
        self.at = at
        self.now = {"name": name, "start": at, "end": min(len(self.d), end if end is not None else len(self.d)), "fields": []}
        self.layers.append(self.now)

    def add(self, key, value, a, z):
        """Champ placé par rapport au début de la couche."""
        if self.at + a > len(self.d):
            raise IndexError
        self.now["fields"].append([key, value, self.at + a, min(len(self.d), self.at + z)])


def detail(d, link=1, wire=0):
    s = Sheet(d)
    try:
        layers(s, d, link, wire)
    except LOST + (KeyError,):
        if s.layers:
            s.layers[-1]["cut"] = True
        else:
            s.open("Data", 0)
    return {"layers": s.layers}


def layers(s, d, link, wire):
    if link == 1:
        s.open("Ethernet II", 0, 14)
        s.add("dst", mac(d), 0, 6)
        s.add("src", mac(d[6:]), 6, 12)
        kind, at = u16(d, 12)[0], 14
        s.add("type", f"0x{kind:04x}", 12, 14)
        for _ in range(3):
            if kind not in (0x8100, 0x88a8):
                break
            s.open("VLAN", at, at + 4)
            s.add("vlan", u16(d, at)[0] & 0xfff, 0, 2)
            s.add("prio", d[at] >> 5, 0, 1)
            kind = u16(d, at + 2)[0]
            s.add("type", f"0x{kind:04x}", 2, 4)
            at += 4
    else:
        kind, at = base(d, link)
        if at:
            s.open({113: "Linux SLL", 276: "Linux SLL2"}.get(link, "Loopback"), 0, at)
            if link == 113:
                s.add("src", mac(d[6:]), 6, 12)
                s.add("type", f"0x{kind:04x}", 14, 16)
            elif link == 276:
                s.add("type", f"0x{kind:04x}", 0, 2)
                s.add("iface", u32(d, 4)[0], 4, 8)
                s.add("src", mac(d[12:]), 12, 18)
    if kind == 0x0806:
        s.open("ARP", at, at + 28)
        op = u16(d, at + 6)[0]
        s.add("op", {1: "request", 2: "reply"}.get(op, op), 6, 8)
        s.add("smac", mac(d[at + 8:]), 8, 14)
        s.add("src", v4(d[at + 14:at + 18]), 14, 18)
        s.add("dmac", mac(d[at + 18:]), 18, 24)
        s.add("dst", v4(d[at + 24:at + 28]), 24, 28)
        return
    if kind not in (0x0800, 0x86dd):
        s.open("Data", at)
        s.add("size", len(d) - at, 0, len(d) - at)
        return
    if kind == 0x0800:
        s.open("IPv4", at, at + (d[at] & 15) * 4)
        s.add("version", 4, 0, 1)
        s.add("hlen", (d[at] & 15) * 4, 0, 1)
        s.add("dscp", d[at + 1] >> 2, 1, 2)
        s.add("len", u16(d, at + 2)[0], 2, 4)
        s.add("id", f"0x{u16(d, at + 4)[0]:04x}", 4, 6)
        f = u16(d, at + 6)[0]
        s.add("frag", " ".join(x for x in ("DF" if f & 0x4000 else "", "MF" if f & 0x2000 else "", f"+{(f & 0x1fff) * 8}" if f & 0x1fff else "") if x) or "–", 6, 8)
        s.add("ttl", d[at + 8], 8, 9)
        s.add("proto", NAMES.get(d[at + 9], d[at + 9]), 9, 10)
        s.add("sum", f"0x{u16(d, at + 10)[0]:04x}", 10, 12)
        s.add("src", v4(d[at + 12:at + 16]), 12, 16)
        s.add("dst", v4(d[at + 16:at + 20]), 16, 20)
    else:
        s.open("IPv6", at, at + 40)
        s.add("version", 6, 0, 1)
        s.add("len", u16(d, at + 4)[0], 4, 6)
        s.add("proto", NAMES.get(d[at + 6], d[at + 6]), 6, 7)
        s.add("ttl", d[at + 7], 7, 8)
        s.add("src", v6(d[at + 8:at + 24]), 8, 24)
        s.add("dst", v6(d[at + 24:at + 40]), 24, 40)
    p, _, _, at, _, frag = ip(d, at, kind)
    b = brief(d, link, wire)
    if frag:
        s.open("Data", at, b.end)
        s.add("size", b.size, 0, b.end - at)
        return
    if p == 6:
        h = max(20, (d[at + 12] >> 4) * 4)
        s.open("TCP", at, at + h)
        s.add("sport", b.sp, 0, 2)
        s.add("dport", b.dp, 2, 4)
        s.add("seq", b.seq, 4, 8)
        s.add("ack", b.ack, 8, 12)
        s.add("hlen", h, 12, 13)
        s.add("flags", letters(b.flags) or "–", 13, 14)
        s.add("win", u16(d, at + 14)[0], 14, 16)
        s.add("sum", f"0x{u16(d, at + 16)[0]:04x}", 16, 18)
        options(s, d[at:at + h])
    elif p == 17:
        s.open("UDP", at, at + 8)
        s.add("sport", b.sp, 0, 2)
        s.add("dport", b.dp, 2, 4)
        s.add("len", u16(d, at + 4)[0], 4, 6)
        s.add("sum", f"0x{u16(d, at + 6)[0]:04x}", 6, 8)
    elif p in (1, 58):
        s.open("ICMP" if p == 1 else "ICMPv6", at, b.end)
        s.add("type", f"{d[at]} {(ICMP4 if p == 1 else ICMP6).get(d[at], '')}".strip(), 0, 1)
        s.add("code", f"{d[at + 1]} {UNREACH.get(d[at + 1], '') if p == 1 and d[at] == 3 else ''}".strip(), 1, 2)
        s.add("sum", f"0x{u16(d, at + 2)[0]:04x}", 2, 4)
        if d[at] in ((0, 8) if p == 1 else (128, 129)):
            s.add("id", u16(d, at + 4)[0], 4, 6)
            s.add("seq", u16(d, at + 6)[0], 6, 8)
        elif p == 58 and d[at] in (135, 136):
            s.add("target", v6(d[at + 8:at + 24]), 8, 24)
        return
    if b.end > b.off:
        content(s, b, d[b.off:b.end])


def options(s, h):
    at = 20
    while at < len(h) and h[at]:
        if h[at] == 1:
            at += 1
            continue
        n = h[at + 1]
        if n < 2:
            break
        v = h[at + 2:at + n]
        k = {2: "mss", 3: "wscale", 4: "sackok", 5: "sack", 8: "tstamp"}.get(h[at], "option")
        s.add(k, {"mss": lambda: u16(v)[0], "wscale": lambda: 1 << min(v[0], 14), "tstamp": lambda: u32(v)[0]}.get(k, lambda: "✓" if k == "sackok" else f"{h[at]} ({n} o)")(), at, at + n)
        at += n


def content(s, b, p):
    k, at = b.proto, b.off
    if k in ("dns", "mdns", "llmnr"):
        m = message(b, p)
        r, w = dns(m), at + len(p) - len(m)
        if r:
            s.open({"dns": "DNS", "mdns": "mDNS", "llmnr": "LLMNR"}[k], w)
            s.add("id", f"0x{r['id']:04x}", 0, 2)
            s.add("kind", "response" if r["qr"] else "query", 2, 4)
            if r["qr"]:
                s.add("rcode", RCODE.get(r["code"], r["code"]), 3, 4)
            for n, t, a, z in r["q"]:
                s.add("question", f"{RR.get(t, t)} {n}", a, z)
            for n, t, ttl, v, a, z in r["an"]:
                s.add("answer", f"{RR.get(t, t)} {n} → {v} (TTL {ttl})", a, z)
            return
    if k == "tls":
        rs = records(p)
        for t, v, a, z in rs:
            s.open("TLS " + RECORD[t], at + a, at + z)
            s.add("version", TLSV.get(v, f"0x{v:04x}"), 1, 3)
            s.add("len", u16(p, a + 3)[0], 3, 5)
            if t == 22:
                s.add("message", shake(p, a), 5, 6)
                c, w = client(p[a:]), server(p[a:])
                if c:
                    if c["name"]:
                        s.add("sni", c["name"], *c["at"])
                    if c["versions"]:
                        s.add("versions", ", ".join(TLSV[x] for x in c["versions"] if x in TLSV), 5, 6)
                    if c["alpn"]:
                        s.add("alpn", ", ".join(c["alpn"]), 5, 6)
                if w:
                    s.add("chosen", TLSV.get(w, f"0x{w:04x}"), 9, 11)
        if rs:
            return
    if k in ("http", "ssdp") and p[:4] in METHODS:
        h = heads(p)
        z = h[-1][2] if h else 0
        s.open("HTTP" if k == "http" else "SSDP", at, at + z)
        for i, (t, a, e) in enumerate(h):
            n, c, v = t.partition(":")
            s.add("start" if not i or not c else "=" + n, t if not i or not c else v.strip(), a, e)
        if z + 4 < len(p):
            s.open("Data", at + z + 4)
            s.add("size", len(p) - z - 4, 0, len(p) - z - 4)
        return
    if k == "dhcp" and len(p) >= 240:
        t, o = lease(p)
        s.open("DHCP", at, at + len(p))
        s.add("message", t, *(o[53][1:] if 53 in o else (0, 1)))
        s.add("id", f"0x{u32(p, 4)[0]:08x}", 4, 8)
        s.add("ciaddr", v4(p[12:16]), 12, 16)
        s.add("yiaddr", v4(p[16:20]), 16, 20)
        s.add("smac", mac(p[28:]), 28, 34)
        for c, key in ((12, "hostname"), (60, "vendor"), (15, "domain"), (50, "wanted"), (54, "server"), (1, "mask"), (3, "router"), (6, "dns"), (51, "lease")):
            if c in o:
                v, a, z = o[c]
                s.add(key, text(v) if c in (12, 60, 15) else u32(v)[0] if c == 51 else ", ".join(v4(v[i:i + 4]) for i in range(0, len(v) // 4 * 4, 4)), a, z)
        return
    if k == "ntp" and len(p) >= 48:
        s.open("NTP", at, at + 48)
        s.add("version", p[0] >> 3 & 7, 0, 1)
        s.add("mode", {3: "client", 4: "server", 5: "broadcast"}.get(p[0] & 7, p[0] & 7), 0, 1)
        s.add("stratum", p[1], 1, 2)
        n = u32(p, 40)[0]
        if n > 2208988800:
            s.add("clock", datetime.datetime.fromtimestamp(n - 2208988800, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), 40, 48)
        return
    if k == "stun" and stun(p):
        s.open("STUN", at)
        s.add("message", stunned(p), 0, 2)
        s.add("len", u16(p, 2)[0], 2, 4)
        s.add("id", p[8:20].hex(), 8, 20)
        x = 20
        while x + 4 <= len(p):
            c, n = struct.unpack_from("!HH", p, x)
            if c == 0x20 and n >= 8 and p[x + 5] == 1:
                a = bytes(i ^ j for i, j in zip(p[x + 8:x + 12], p[4:8]))
                s.add("mapped", f"{v4(a)}:{u16(p, x + 6)[0] ^ 0x2112}", x, x + 4 + n)
            x += 4 + n + -n % 4
        return
    if k == "quic" and quic(p):
        s.open("QUIC", at)
        s.add("version", {b"\0\0\0\1": "1", b"\x6b\x33\x43\xcf": "2"}.get(bytes(p[1:5]), "draft"), 1, 5)
        s.add("size", b.size, 0, len(p))
        return
    s.open("Data", at, b.end)
    s.add("size", b.size, 0, len(p))
