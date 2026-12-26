"""Lecture d'un commutateur par SNMP v2c ou v3 (authentifié, sans chiffrement) : bibliothèque standard seule, lecture uniquement."""
import hashlib
import hmac
import os
import socket
import time

from app.sources import Poller

BRANDS = {9: "Cisco", 11: "HPE", 43: "3Com", 171: "D-Link", 207: "Allied Telesis", 259: "Edgecore", 674: "Dell", 890: "Zyxel", 1588: "Brocade", 1916: "Extreme",
          2011: "Huawei", 2636: "Juniper", 3955: "Linksys", 4526: "Netgear", 5227: "Buffalo", 6574: "Synology", 8072: "Linux (net-snmp)", 10456: "Planet",
          11863: "TP-Link", 12356: "Fortinet", 14823: "Aruba", 14988: "MikroTik", 24681: "QNAP", 25053: "Ruckus", 25506: "HPE / H3C", 30065: "Arista",
          41112: "Ubiquiti", 55062: "QNAP"}
# algorithme -> (fonction, longueur de la signature) : RFC 3414 et RFC 7860
AUTH = {"md5": ("md5", 12), "sha": ("sha1", 12), "sha256": ("sha256", 24), "sha512": ("sha512", 48)}
GET, REPLY, BULK, REPORT = 0xA0, 0xA2, 0xA5, 0xA8
ROWS = 8000


class SnmpError(Exception):
    def __init__(self, motif):
        super().__init__(motif)
        self.motif = motif


def tlv(tag, body):
    n = len(body)
    if n < 128:
        return bytes((tag, n)) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((tag, 128 | len(size))) + size + body


def integer(v):
    return tlv(2, v.to_bytes(v.bit_length() // 8 + 1, "big", signed=True))


def octets(b):
    return tlv(4, b)


def seq(*l):
    return tlv(0x30, b"".join(l))


def oid(t):
    out = bytearray()
    for v in (t[0] * 40 + t[1], *t[2:]):
        part = [v & 127]
        while v := v >> 7:
            part.append(128 | v & 127)
        out += bytes(reversed(part))
    return tlv(6, bytes(out))


def dotted(s):
    return tuple(int(x) for x in s.split("."))


def head(b, i, end):
    """(étiquette, début, fin) de l'élément placé en i."""
    if i + 2 > end:
        raise ValueError("court")
    tag, n, i = b[i], b[i + 1], i + 2
    if n & 128:
        k = n & 127
        if not 0 < k <= 4 or i + k > end:
            raise ValueError("longueur")
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    if i + n > end:
        raise ValueError("tronqué")
    return tag, i, i + n


def items(b, i, end):
    out = []
    while i < end:
        x = head(b, i, end)
        out.append(x)
        i = x[2]
    return out


def value(b, x):
    tag, i, j = x
    if tag == 2:
        return int.from_bytes(b[i:j], "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(b[i:j], "big")
    if tag in (4, 0x40, 0x44):
        return bytes(b[i:j])
    if tag == 6:
        out, v = [], 0
        for c in b[i:j]:
            v = v << 7 | c & 127
            if not c & 128:
                out.append(v)
                v = 0
        if not out:
            raise ValueError("oid")
        a = min(out[0] // 40, 2)
        return (a, out[0] - a * 40, *out[1:])
    return None         # nul, objet absent, fin de table


def key(name, password, engine):
    """Clé propre à un équipement, tirée du mot de passe (RFC 3414, A.2)."""
    p = password.encode()
    ku = hashlib.new(name, (p * (1048576 // len(p) + 1))[:1048576]).digest()
    return hashlib.new(name, ku + engine + ku).digest()


def pdu(kind, rid, oids, rows=0):
    return tlv(kind, integer(rid) + integer(0) + integer(rows) + seq(*(seq(oid(o), b"\5\0") for o in oids)))


def message3(mid, flags, engine, boots, clock, user, sign, body):
    usm = seq(octets(engine), integer(boots), integer(clock), octets(user), octets(sign), octets(b""))
    return seq(integer(3), seq(integer(mid), integer(65507), octets(bytes((flags,))), integer(3)), octets(usm), seq(octets(engine), octets(b""), body))


def discovery(mid=1):
    """Question sans identifiant : l'équipement répond par son numéro de moteur, donc sa marque."""
    return message3(mid, 4, b"", 0, 0, b"", b"", pdu(GET, mid, []))


def open3(b):
    """Réponse v3 dépliée ; « at » situe la signature, à remettre à zéro pour la vérifier."""
    ver, glob, sec, scoped = items(b, *head(b, 0, len(b))[1:])[:4]
    if value(b, ver) != 3:
        raise ValueError("version")
    e, boots, clock, user, sign, _ = items(b, *head(b, sec[1], sec[2])[1:])
    if scoped[0] != 0x30:
        raise ValueError("chiffré")
    return {"mid": value(b, items(b, *glob[1:])[0]), "engine": value(b, e), "boots": value(b, boots), "time": value(b, clock), "at": sign[1:], "pdu": items(b, *scoped[1:])[2]}


def rows(b, x):
    """(genre, numéro, erreur, [(oid, valeur, étiquette)])"""
    rid, err, _, l = items(b, *x[1:])[:4]
    out = []
    for r in items(b, *l[1:]):
        k, v = items(b, *r[1:])[:2]
        out.append((value(b, k), value(b, v), v[0]))
    return x[0], value(b, rid), value(b, err), out


class Agent:
    def __init__(self, host, port=161, version="2c", community="", user="", auth="sha", password="", timeout=2.0):
        self.to, self.v3, self.community, self.user = (host, port), version == "3", community.encode(), user.encode()
        self.auth = AUTH[auth] if self.v3 and password else None
        self.password, self.timeout = password, timeout
        self.engine, self.boots, self.clock, self.at, self.key = b"", 0, 0, 0.0, b""
        self.n = int.from_bytes(os.urandom(3), "big")

    def _send(self, make):
        """Un aller-retour, répété une fois ; les réponses qui ne correspondent pas sont ignorées."""
        family, kind, proto, _, to = socket.getaddrinfo(*self.to, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, kind, proto) as s:
            s.connect(to)
            for _ in range(2):
                self.n = (self.n + 1) % 2 ** 30 or 1
                s.send(make(self.n))
                end = time.monotonic() + self.timeout
                while (left := end - time.monotonic()) > 0:
                    s.settimeout(left)
                    try:
                        b = s.recv(65535)
                    except TimeoutError:
                        break
                    try:
                        r = self._read(b, self.n)
                    except (ValueError, IndexError, TypeError):
                        continue
                    if r:
                        return r
        raise SnmpError("silent")

    def _read(self, b, n):
        if not self.v3:
            ver, com, x = items(b, *head(b, 0, len(b))[1:])[:3]
            r = rows(b, x)
            return r if value(b, ver) == 1 and r[0] == REPLY and r[1] == n else None
        m = open3(b)
        if m["mid"] != n:
            return None
        r = rows(b, m["pdu"])
        i, j = m["at"]
        good = bool(self.auth and self.key) and j - i == self.auth[1] and hmac.compare_digest(
            b[i:j], hmac.new(self.key, b[:i] + bytes(j - i) + b[j:], self.auth[0]).digest()[:self.auth[1]])
        if r[0] == REPORT:
            return (*r, m, good)
        return r if r[0] == REPLY and r[1] == n and (good or not self.auth) else None

    def _make(self, kind, oids, size):
        def make(n):
            body = pdu(kind, n, oids, size)
            if not self.v3:
                return seq(integer(1), octets(self.community), body)
            clock = self.clock + int(time.monotonic() - self.at)
            if not self.auth:
                return message3(n, 4, self.engine, self.boots, clock, self.user, b"", body)
            build = lambda sign: message3(n, 5, self.engine, self.boots, clock, self.user, sign, body)
            return build(hmac.new(self.key, build(bytes(self.auth[1])), self.auth[0]).digest()[:self.auth[1]])
        return make

    def _learn(self, m):
        if m["engine"] != self.engine or not self.key:
            self.engine = m["engine"]
            self.key = key(self.auth[0], self.password, self.engine) if self.auth else b""
        self.boots, self.clock, self.at = m["boots"], m["time"], time.monotonic()

    def _ask(self, kind, oids, size=0):
        for _ in range(4):
            if self.v3 and not self.engine:
                r = self._send(discovery)
                if len(r) < 6 or not r[4]["engine"]:
                    raise SnmpError("parse")
                self._learn(r[4])
            r = self._send(self._make(kind, oids, size))
            if r[0] == REPORT:
                why = r[3][0][0][9] if r[3] and len(r[3][0][0]) > 9 else 0
                if why == 2 and (r[5] or not self.auth):    # horloge : seule une réponse signée est crue
                    self._learn(r[4])
                    continue
                if why == 4:
                    self.engine, self.key = b"", b""
                    continue
                raise SnmpError("auth")
            if r[2]:
                raise SnmpError("auth" if r[2] == 16 else "parse")
            return r[3]
        raise SnmpError("auth")

    def get(self, *oids):
        got = {k: v for k, v, _ in self._ask(GET, [dotted(o) for o in oids])}
        return [got.get(dotted(o)) for o in oids]

    def walk(self, root):
        """Table entière : {fin de l'identifiant: valeur}."""
        root = at = dotted(root)
        out = {}
        while len(out) < ROWS:
            for k, v, tag in self._ask(BULK, [at], 25) or [((), None, 0x82)]:
                if tag == 0x82 or k[:len(root)] != root or k <= at:
                    return out
                out[k[len(root):]] = v
                at = k
        return out


def text(v, n=60):
    return "".join(c if c.isprintable() else " " for c in v.decode("utf-8", "replace")).strip()[:n] if isinstance(v, bytes) else ""


def mac(v):
    return ":".join(f"{x:02x}" for x in v) if v is not None and len(v) == 6 and any(v) else ""


SYSTEM = ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.17.1.1.0")
IF, IFX = "1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1."
BASE, FDB, QFDB = "1.3.6.1.2.1.17.1.4.1.2", "1.3.6.1.2.1.17.4.3.1.2", "1.3.6.1.2.1.17.7.1.2.2.1.2"
LLDP, LOCAL, POE = "1.0.8802.1.1.2.1.4.1.1.", "1.0.8802.1.1.2.1.3.7.1.3", "1.3.6.1.2.1.105.1.1.1.6"
WIRED, LAG = (6, 62, 69, 117), 161


class Switch(Poller):
    """Un commutateur : ports et débits à chaque tour, voisins et adresses un tour sur quatre."""
    period = 15

    def __init__(self, agent, period=None):
        super().__init__(period)
        self.agent, self.net, self.old, self.turn = agent, {}, {}, 0
        self.neigh, self.fdb, self.power, self.base = [], {}, {}, {}

    def _table(self, root):
        return {k[0]: v for k, v in self.agent.walk(root).items() if len(k) == 1}

    def _optional(self, root):
        """Table qu'un modèle peut ne pas fournir."""
        try:
            return self.agent.walk(root)
        except SnmpError as x:
            if x.motif == "parse":
                return {}
            raise

    def poll(self):
        descr, obj, up, name, bridge = self.agent.get(*SYSTEM)
        t = lambda root: self._table(root)
        kinds, oper = t(IF + "3"), t(IF + "8")
        names, alias, labels = t(IFX + "1"), t(IFX + "18"), t(IF + "2")
        speeds, slow = t(IFX + "15"), t(IF + "5")
        now = time.monotonic()
        down, upl = t(IFX + "10") or t(IF + "16"), t(IFX + "6") or t(IF + "10")
        bad_in, bad_out = t(IF + "14"), t(IF + "20")
        if self.turn % 4 == 0:
            self.base = {i: port for port, i in t(BASE).items() if isinstance(i, int)}
        number = {i: self.base.get(i, i if not self.base else None) for i in kinds}
        new, ports = {}, []
        for i, kind in kinds.items():
            on = oper.get(i) == 1
            if number[i] is None or kind not in WIRED and not (kind == LAG and on):
                continue
            new[i] = (now, down.get(i), upl.get(i))
            was = self.old.get(i)
            rate = lambda k: round((new[i][k] - was[k]) * 8 / (now - was[0]) / 1e6, 3) if was and now > was[0] and None not in (new[i][k], was[k]) and new[i][k] >= was[k] else None
            errs = [x for x in (bad_in.get(i), bad_out.get(i)) if x is not None]
            label = text(names.get(i)) or text(labels.get(i))
            ports.append({"i": number[i], "name": text(alias.get(i)) or label, "label": label, "up": on, "speed": (speeds.get(i) or (slow.get(i) or 0) // 1000000 or None) if on else None,
                          "poe": None, "down": rate(1), "upl": rate(2), "errors": sum(errs) if errs else None, "lag": kind == LAG})
        self.old = new
        ports.sort(key=lambda p: p["i"])
        if self.turn % 4 == 0:
            self._around(ports, number)
        for p in ports:
            p["power"] = self.power.get(p["i"])
        ent = obj[6] if obj and len(obj) > 6 and obj[:6] == (1, 3, 6, 1, 4, 1) else None
        self.net = {"name": text(name), "descr": text(descr, 120), "brand": BRANDS.get(ent, ""), "mac": mac(bridge), "uptime": up // 100 if isinstance(up, int) else None,
                    "ports": ports, "neigh": self.neigh, "fdb": self.fdb}
        self.turn += 1

    def _around(self, ports, number):
        known = {p["i"] for p in ports}
        place = lambda n: n if n in known else number.get(n) if number.get(n) in known else None
        fdb = {}
        for k, port in (self._optional(QFDB) or self._optional(FDB)).items():
            m, at = mac(k[-6:]), place(port)
            if m and at is not None and not k[-6] & 1:
                fdb.setdefault(m, at)
        by = {}
        for p in ports:
            by.setdefault(p["label"], p["i"])
        local = {k[0]: by.get(text(v)) for k, v in self._optional(LOCAL).items() if k}
        col = {n: self._optional(LLDP + n) for n in ("4", "5", "7", "8", "9")}
        neigh = []
        for k, chassis in col["5"].items():
            at = (local.get(k[1]) if local.get(k[1]) is not None else place(k[1])) if len(k) == 3 else None
            if at is None:
                continue
            port = col["7"].get(k)
            neigh.append({"port": at, "mac": mac(chassis) if col["4"].get(k) == 4 else "", "name": text(col["9"].get(k)),
                          "rport": text(col["8"].get(k)) or (mac(port) if isinstance(port, bytes) and len(port) == 6 and not port.isascii() else text(port))})
        self.fdb, self.neigh = fdb, neigh
        self.power = {place(k[-1]): v == 3 for k, v in self._optional(POE).items() if k and place(k[-1]) is not None}
