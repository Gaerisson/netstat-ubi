"""Conversations d'une capture, points à regarder et suivi d'un échange."""
from . import decode as D

BACK, AGAIN, RESET = 1, 2, 4      # sens retour, déjà envoyé ou en désordre, connexion coupée
QUIET = 3_000_000                 # µs sans réponse avant de le dire
NAMES, WAITING, HELLO, HELLOS = 20_000, 20_000, 16_384, 256
MOST = 262_144                    # octets montrés pour un échange suivi
MAIL = (25, 587, 2525)
KINDS = ("refused", "unanswered", "lost", "dnserr", "dnsmute", "clear")


def swapped(b):
    """Capture commencée en route : qui est le serveur ? Celui qui a le port de service."""
    if b.dst[:2] == "ff" or b.dst == "255.255.255.255" or "." in b.dst and 224 <= int(b.dst.split(".")[0]) < 240:
        return False
    return b.sp < 1024 <= b.dp or b.sp < 32768 <= b.dp


class Flow:
    __slots__ = ("id", "l4", "proto", "a", "b", "sp", "dp", "name", "tls", "n", "n2", "v", "v2", "t0", "t1", "syn", "asked", "replied", "known", "rst",
                 "nxt", "nxt2", "data", "lost", "rtt", "buf", "clear")

    def __init__(self, i, l4, proto, a, b, sp, dp, t):
        self.id, self.l4, self.proto, self.a, self.b, self.sp, self.dp = i, l4, proto, a, b, sp, dp
        self.name = self.tls = self.clear = ""
        self.n = self.n2 = self.v = self.v2 = self.data = self.lost = 0
        self.t0 = self.t1 = t
        self.syn = self.nxt = self.nxt2 = self.rtt = self.buf = None
        self.asked, self.replied, self.known, self.rst = t, False, False, 0


class Book:
    def __init__(self, cap=50_000):
        self.cap, self.flows, self.keys, self.full = cap, [], {}, False
        self.names, self.wait, self.wrong = {}, {}, {}
        self.last = self.hellos = 0

    def add(self, b, d, wire, t):
        """Range un paquet : (numéro de conversation, drapeaux)."""
        self.last = max(self.last, t)
        key = (b.l4, b.src, b.sp, b.dst, b.dp)
        f = self.keys.get(key)
        first = b.l4 == "tcp" and b.flags & 18 == D.SYN
        if f and first and (f.known or f.syn not in (None, b.seq)):
            f = None
        if not f:
            if len(self.flows) >= self.cap:
                return self.rest(wire, t)
            f = self.open(b, key, t, first)
        back = (b.src, b.sp) != (f.a, f.sp)
        f.t0, f.t1 = min(f.t0, t), max(f.t1, t)
        if back:
            f.n2 += 1
            f.v2 += wire
        else:
            f.n += 1
            f.v += wire
        flags = BACK if back else 0
        if b.l4 == "tcp":
            flags |= self.tcp(f, b, back, t)
        if b.proto != b.l4:
            if f.proto == f.l4:
                f.proto = b.proto
            self.app(f, b, d[b.off:b.end], back, t)
        elif b.size:
            if f.buf is not None and not back:
                self.hello(f, d[b.off:b.end])
            elif not back and b.dp in (21, 110, 143) + MAIL and not f.clear:
                self.mail(f, d[b.off:b.off + 200])
        return f.id, flags

    def open(self, b, key, t, first):
        turn = b.l4 == "tcp" and b.flags & 18 == 18 or not first and b.l4 in ("tcp", "udp") and swapped(b)
        a, z = ((b.dst, b.dp), (b.src, b.sp)) if turn else ((b.src, b.sp), (b.dst, b.dp))
        f = Flow(len(self.flows), b.l4, b.proto, a[0], z[0], a[1], z[1], t)
        if first:
            f.syn = b.seq
        else:
            f.known = b.l4 == "tcp" and b.flags & 18 != 18
        self.flows.append(f)
        self.keys[key] = self.keys[(b.l4, b.dst, b.dp, b.src, b.sp)] = f
        return f

    def rest(self, wire, t):
        """Au-delà de la limite, tout va dans une dernière conversation commune."""
        if not self.full:
            self.full = True
            self.flows.append(Flow(self.cap, "other", "other", "", "", 0, 0, t))
        f = self.flows[-1]
        f.n, f.v, f.t1 = f.n + 1, f.v + wire, max(f.t1, t)
        return f.id, 0

    def tcp(self, f, b, back, t):
        out = 0
        if b.flags & D.RST:
            f.rst = f.rst or (2 if back else 1)
            out = RESET
        if back:
            if b.flags & D.SYN and not f.replied and f.syn is not None:
                f.rtt = (t - f.asked) / 1000
            f.replied = f.replied or not b.flags & D.RST
        elif b.flags & D.SYN:
            if f.nxt is not None:
                out |= AGAIN
            f.asked = t
        elif not b.flags & D.RST:
            f.known = True
        size = b.size + (1 if b.flags & (D.SYN | D.FIN) else 0)
        if size:
            nxt = f.nxt2 if back else f.nxt
            gone = 0 if nxt is None else (b.seq - nxt + 0x80000000 & 0xffffffff) - 0x80000000
            if b.size:
                f.data += 1
                if gone < 0 and not (b.size == 1 and gone == -1):
                    out |= AGAIN
                    f.lost += 1
            if nxt is None or gone + size > 0:
                nxt = b.seq + size & 0xffffffff
                if back:
                    f.nxt2 = nxt
                else:
                    f.nxt = nxt
        return out

    def app(self, f, b, p, back, t):
        if b.proto == "tls":
            if p[0] == 22 and len(p) > 5:
                if not back and not f.name and p[5] == 1:
                    self.hello(f, p)
                elif back and not f.tls and p[5] == 2:
                    f.tls = D.TLSV.get(D.server(p), "")
        elif b.proto == "http" and not back:
            for x, _, _ in D.heads(p[:8192]):
                k, _, v = x.partition(":")
                k = k.lower()
                if k == "host" and not f.name:
                    f.name = v.strip().lower()[:255]
                elif k == "authorization" and v.strip()[:5].lower() == "basic":
                    f.clear = "HTTP Basic"
        elif b.proto in ("dns", "mdns", "llmnr"):
            self.dns(f, D.dns(D.message(b, p)), b.proto == "dns", t)

    def hello(self, f, p):
        """Le premier message TLS peut tenir sur plusieurs paquets."""
        held = f.buf is not None
        p = (f.buf or b"") + bytes(p)
        c = D.client(p)
        f.name = c["name"] if c else ""
        more = c and not f.name and not c["whole"] and len(p) < HELLO and (held or self.hellos < HELLOS)
        self.hellos += bool(more) - held
        f.buf = p if more else None

    def mail(self, f, p):
        x = bytes(p).upper().split(None, 2)
        if f.dp in (21, 110) and len(x) > 1 and x[0] == b"PASS":
            f.clear = "FTP" if f.dp == 21 else "POP3"
        elif f.dp == 143 and len(x) > 2 and x[1] == b"LOGIN":
            f.clear = "IMAP"
        elif f.dp in MAIL and len(x) > 1 and x[0] == b"AUTH" and x[1] in (b"PLAIN", b"LOGIN"):
            f.clear = "SMTP"

    def dns(self, f, m, plain, t):
        if not m or not m["q"] and not m["an"]:
            return
        name = m["q"][0][0].lower() if m["q"] else m["an"][0][0].lower()
        f.name = f.name or name
        if not m["qr"]:
            if plain and len(self.wait) < WAITING:
                self.wait.setdefault((f.id, m["id"], name), t)
            return
        for _, k, _, v, _, _ in m["an"]:
            if k in (1, 28) and (v in self.names or len(self.names) < NAMES):
                self.names[v] = name
        if plain:
            t0 = self.wait.pop((f.id, m["id"], name), None)
            if t0 is not None and f.rtt is None:
                f.rtt = (t - t0) / 1000
            if m["code"] and (len(self.wrong) < 1000 or (name, f.b) in self.wrong):
                w = self.wrong.setdefault((name, f.b), [0, f.id, D.RCODE.get(m["code"], str(m["code"]))])
                w[0] += 1

    def called(self, f):
        return f.name or self.names.get(f.b, "")

    def state(self, f):
        if f.syn is not None and not f.replied:
            if f.rst == 2:
                return "refused"
            if not f.rst and self.last - f.asked > QUIET:
                return "unanswered"
        return "reset" if f.rst else ""

    def public(self, f):
        r = {k: getattr(f, k) for k in ("id", "l4", "proto", "a", "b", "sp", "dp", "tls", "n", "n2", "v", "v2", "t0", "t1", "lost", "clear")}
        return r | {"name": self.called(f), "rtt": None if f.rtt is None else round(max(0, f.rtt), 1), "state": self.state(f)}

    def points(self, most=200):
        """Ce qui mérite un coup d'œil, regroupé par serveur et par port."""
        out = {}

        def put(kind, f, count=1, text="", why=""):
            k = (kind, text or f.b, 0 if text else f.dp)
            p = out.setdefault(k, {"kind": kind, "count": 0, "text": text, "why": why, "a": f.a, "b": f.b, "port": f.dp, "name": self.called(f), "flow": f.id})
            p["count"] += count
            if p["a"] != f.a:
                p["a"] = ""

        for f in self.flows:
            s = self.state(f)
            if s in ("refused", "unanswered"):
                put(s, f)
            if f.lost >= 3 and f.lost * 100 > f.data:
                put("lost", f, f.lost)
            if f.clear:
                put("clear", f, why=f.clear)
        for (name, _), (n, i, why) in self.wrong.items():
            put("dnserr", self.flows[i], n, name, why)
        for (i, _, name), t in self.wait.items():
            if self.last - t > QUIET:
                put("dnsmute", self.flows[i], 1, name)
        return sorted(out.values(), key=lambda p: (KINDS.index(p["kind"]), -p["count"]))[:most]



def clean(b):
    t = bytes(b).decode("utf-8", "replace").replace("\r\n", "\n").replace("\ufffd", ".")
    return "".join(c if c.isprintable() or c in "\n\t" else "." for c in t)


def follow(rows, ordered, most=MOST):
    """Échange remis en ordre. rows : (retour, numéro de séquence, octets, octets absents de la capture)."""
    parts, left, missing, cut = [], most, 0, False
    ways = {False: [None, {}], True: [None, {}]}

    def put(back, d):
        nonlocal left, cut
        if len(d) > left:
            cut, d = True, d[:left]
        left -= len(d)
        if not d:
            return
        if ordered and parts and parts[-1]["back"] == back and "raw" in parts[-1]:
            parts[-1]["raw"] += d
        else:
            parts.append({"back": back, "raw": bytearray(d)})

    def hole(back, n):
        nonlocal missing
        if n > 0:
            missing += n
            parts.append({"back": back, "gap": n})

    def drain(back, force):
        way = ways[back]
        while way[1] and left:
            seq = min(way[1], key=lambda s: far(s, way[0]))
            gap = far(seq, way[0])
            if gap > 0 and not force and len(way[1]) < 64:
                return
            d, lack = way[1].pop(seq)
            if gap > 0:
                hole(back, gap)
            elif len(d) + lack <= -gap:
                continue
            put(back, d[max(0, -gap):])
            hole(back, lack)
            way[0] = seq + len(d) + lack & 0xffffffff

    for back, seq, d, lack in rows:
        back = bool(back)
        if not left:
            cut = True
            break
        if not ordered:
            put(back, d)
            hole(back, int(lack))
            continue
        way = ways[back]
        if way[0] is None:
            way[0] = seq
        old = way[1].get(seq)
        if not old or len(old[0]) < len(d):
            way[1][seq] = (d, int(lack))
        drain(back, False)
    for back in ways:
        drain(back, True)
    return {"parts": [{"back": p["back"], "gap": p["gap"]} if "gap" in p else {"back": p["back"], "text": clean(p["raw"])} for p in parts], "missing": missing, "cut": cut}


def far(a, b):
    """Écart entre deux numéros de séquence, qui repassent par zéro."""
    return (a - b + 0x80000000 & 0xffffffff) - 0x80000000
