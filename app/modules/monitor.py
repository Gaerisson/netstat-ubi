"""Surveillance intégrée : ping, TCP, HTTP(S), DNS et expiration de certificat."""
import http.client, ipaddress, os, queue, socket, ssl, struct, threading, time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

now = time.time
UP, DOWN, PENDING, PAUSE = 1, 0, 2, 3
SAME = ("kind", "target", "port", "expect")
MAX_RUN, BEATS, POINTS, HOPS, BODY = 16, 50, 300, 5, 1 << 20


# --- essais : (True | False | None, durée en ms, motif, (jours avant expiration, durée de vie) ou None) ; None = l'essai n'a pas pu être fait ---

def _where(m, port):
    t = m["target"]
    u = urlsplit(t if "://" in t else "//" + (f"[{t}]" if t.count(":") > 1 and "[" not in t else t))
    return u.hostname or "", m["port"] or u.port or port


def _tls():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE       # on mesure la disponibilité ; l'expiration est lue à part
    return c


def _item(d, i):
    """Un élément DER : (type, début du contenu, fin)."""
    n, i = d[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7f
        n, i = int.from_bytes(d[i:i + k], "big"), i + k
    if i + n > len(d):
        raise ValueError
    return n, i, i + n


def _date(d, i):
    _, a, b = _item(d, i)
    s = d[a:b].decode("ascii")
    if d[i] == 0x17:
        s = ("19" if s[:2] >= "50" else "20") + s
    return datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc).timestamp(), b


def validity(der):
    """Dates de début et de fin d'un certificat DER, en secondes, ou None."""
    try:
        _, i, _ = _item(der, 0)
        _, i, _ = _item(der, i)
        if der[i] == 0xa0:
            i = _item(der, i)[2]
        for _ in range(3):                   # numéro, algorithme, émetteur
            i = _item(der, i)[2]
        _, i, _ = _item(der, i)              # validité : début puis fin
        start, i = _date(der, i)
        return start, _date(der, i)[0]
    except (ValueError, IndexError):
        return None


def served(host, port, name, timeout):
    """Validité du certificat présenté pour ce nom, sans rien demander d'autre au serveur."""
    with socket.create_connection((host, port), timeout) as s, _tls().wrap_socket(s, server_hostname=name) as w:
        return validity(w.getpeercert(True) or b"")


def _left(v):
    return v and (int((v[1] - now()) // 86400), (v[1] - v[0]) / 86400)


def _tcp(m):
    t = time.perf_counter()
    socket.create_connection(_where(m, 80), m["timeout"]).close()
    return True, _ms(t), "", None


def _cert(m):
    host, port = _where(m, 443)
    t = time.perf_counter()
    cert = _left(served(host, port, host, m["timeout"]))
    return bool(cert) and cert[0] >= 0, _ms(t), "cert" if not cert else "cert_end" if cert[0] < 0 else "", cert


def _http(m):
    url, cert, t = m["target"], None, time.perf_counter()
    if "://" not in url:
        url = "http://" + url
    if m["port"] and not urlsplit(url).port:
        u = urlsplit(url)
        url = u._replace(netloc=f"{u.netloc}:{m['port']}").geturl()
    end = t + m["timeout"]
    for hop in range(HOPS + 1):
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            return False, None, "redirect", cert
        left = max(.1, end - time.perf_counter())
        c = (http.client.HTTPSConnection(u.hostname, u.port, timeout=left, context=_tls()) if u.scheme == "https"
             else http.client.HTTPConnection(u.hostname, u.port, timeout=left))
        try:
            c.connect()
            if u.scheme == "https" and cert is None:
                cert = _left(validity(c.sock.getpeercert(True) or b""))
            c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "monitor/1.0", "Accept": "*/*", "Connection": "close"})
            r = c.getresponse()
            ms = _ms(t)
            if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
                url = urljoin(url, r.getheader("Location"))
                continue
            if r.status >= 400:
                return False, ms, f"http:{r.status}", cert
            if m["expect"]:
                body = b""
                while len(body) < BODY and time.perf_counter() < end:
                    part = r.read1(65536)
                    if not part:
                        break
                    body += part
                if m["expect"].encode() not in body:
                    return False, ms, "text", cert
            return True, ms, "", cert
        finally:
            c.close()
    return False, None, "redirect", cert


def _dns(m):
    host, port = _where(m, 53)
    ref = os.urandom(2)
    name = (m["expect"] or "example.com").strip(".").encode("idna")
    q = ref + b"\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(p)]) + p for p in name.split(b".")) + b"\0\0\1\0\1"
    fam, kind, proto, _, to = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    with socket.socket(fam, kind, proto) as s:
        s.connect(to)
        t = time.perf_counter()
        s.send(q)
        while True:
            left = m["timeout"] - (time.perf_counter() - t)
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
            r = s.recv(4096)
            if len(r) >= 12 and r[:2] == ref:
                ok = r[3] & 15 == 0
                return ok, _ms(t), "" if ok else "answer", None


def open_ping(fam):
    proto = socket.IPPROTO_ICMPV6 if fam == socket.AF_INET6 else socket.IPPROTO_ICMP
    try:
        return socket.socket(fam, socket.SOCK_DGRAM, proto)
    except OSError:
        return socket.socket(fam, socket.SOCK_RAW, proto)


def is_reply(d, seq, token, v6):
    if d and d[0] >> 4 == 4:
        d = d[(d[0] & 15) * 4:]
    return len(d) >= 8 and d[0] == (129 if v6 else 0) and struct.unpack(">H", d[6:8])[0] == seq and d[8:] == token


def _sum(d):
    n = sum(struct.unpack(f">{len(d) // 2}H", d))
    while n >> 16:
        n = (n & 0xffff) + (n >> 16)
    return ~n & 0xffff


def _ping(m):
    fam, _, _, _, to = socket.getaddrinfo(_where(m, 0)[0], None)[0]
    v6, token, seq = fam == socket.AF_INET6, os.urandom(32), struct.unpack(">H", os.urandom(2))[0]
    try:
        s = open_ping(fam)
    except OSError:
        return None, None, "ping_denied", None
    with s:
        p = struct.pack(">BBHHH", 128 if v6 else 8, 0, 0, os.getpid() & 0xffff, seq) + token
        t = time.perf_counter()
        s.sendto(p[:2] + struct.pack(">H", _sum(p)) + p[4:], to)
        while True:
            left = m["timeout"] - (time.perf_counter() - t)
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
            if is_reply(s.recv(2048), seq, token, v6):
                return True, _ms(t), "", None


def _ms(t):
    return round((time.perf_counter() - t) * 1000, 1)


def probe(m):
    if not m["target"]:
        return None, None, "target", None
    try:
        return {"ping": _ping, "tcp": _tcp, "http": _http, "dns": _dns, "cert": _cert}[m["kind"]](m)
    except TimeoutError:
        return False, None, "timeout", None
    except socket.gaierror:
        return False, None, "dns", None
    except ssl.SSLError:
        return False, None, "tls", None
    except (ConnectionError, http.client.HTTPException) as x:
        return False, None, "refused" if isinstance(x, ConnectionRefusedError) else "closed", None
    except OSError:
        return False, None, "unreachable", None


# --- ordonnancement ---

def aimed(target):
    """Adresse visée par une sonde, sous sa forme normale ; le nom tel quel si ce n'en est pas une."""
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        h = urlsplit(target if "://" in target else "//" + target).hostname or ""
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        return h


class Monitors:
    def __init__(self, store, conf, probe=probe, clock=time.time, avoid=tuple):
        self.store, self.conf, self.probe, self.clock, self.avoid = store, conf, probe, clock, avoid
        self.lock, self.stop, self.done, self.run, self.items = threading.RLock(), threading.Event(), queue.SimpleQueue(), {}, {}
        self.thread, self.cache = None, (0, {})
        known = self.conf["monitors"]
        store.beat_forget([i for i in store.beat_ids() if i not in known])
        self.left = {r["id"]: r for r in store.incidents_open()}      # incidents encore ouverts au dernier arrêt
        self.items = {i: self._new(i, m) for i, m in dict(known).items()}

    def _new(self, i, m):
        x = {"sig": [m[k] for k in SAME], "next": 0, "state": "wait", "since": int(self.clock()), "ms": None, "why": "", "days": None, "life": None,
             "bad": 0, "first": 0, "inc": None, "beats": deque(([b["s"], b["ms"], b["t"]] for b in self.store.beats(i, 0, BEATS)), BEATS)}
        o = self.left.pop(i, None)
        if o:
            x.update(inc=o["i"], state="down", since=o["t"], why=o["why"], bad=m["retries"] + 1, first=o["t"])
        return x

    def _set(self, x, state):
        if x["state"] != state:
            x["state"], x["since"] = state, int(self.clock())

    def _end(self, x):
        if x["inc"]:
            self.store.incident_close(x["inc"], int(self.clock()))
        x.update(inc=None, bad=0)

    def _beat(self, i, x, s, ms, out):
        t = int(self.clock())
        x["beats"].append([s, ms, t])
        out.append((i, t, s, ms))

    def _result(self, i, x, m, r, out):
        ok, ms, why, cert = r
        x.update(ms=ms, why=why)
        if cert:
            x["days"], x["life"] = cert
        if ok is None:                       # l'essai est impossible ici : on ne conclut rien
            self._end(x)
            self._set(x, "unknown")
            return
        t = int(self.clock())
        if ok:
            self._end(x)
            self._set(x, "up")
            return self._beat(i, x, UP, ms, out)
        x["bad"] += 1
        if x["bad"] == 1:
            x["first"] = t
        if x["bad"] <= m["retries"] and not x["inc"]:
            self._set(x, "pending")
            x["next"] = t + min(m["every"], 20)
            return self._beat(i, x, PENDING, None, out)
        if not x["inc"]:
            x["inc"] = self.store.incident_open(i, x["first"], why)
            self._set(x, "down")
        x["next"] = min(x["next"], t + min(m["every"], 20))
        self._beat(i, x, DOWN, None, out)

    def tick(self):
        out, t = [], self.clock()
        with self.lock:
            conf = dict(self.conf["monitors"])
            for i in [i for i in self.items if i not in conf]:
                self._end(self.items.pop(i))
                self.store.beat_forget([i])
            while not self.done.empty():
                i, sig, r = self.done.get()
                self.run.pop(i, None)
                x, m = self.items.get(i), conf.get(i)
                if x and m and x["sig"] == sig == [m[k] for k in SAME] and m["on"] and not m["pause"]:
                    self._result(i, x, m, r, out)
            for i, m in conf.items():
                x = self.items.get(i)
                if not x:
                    x = self.items[i] = self._new(i, m)
                sig = [m[k] for k in SAME]
                if x["sig"] != sig:
                    self._end(x)
                    x.update(sig=sig, state="wait", since=int(t), ms=None, why="", days=None, life=None, next=0)
                idle = "off" if not m["on"] else "pause" if m["pause"] else ""
                if idle:
                    if x["state"] != idle:
                        self._end(x)
                        self._set(x, idle)
                        x.update(ms=None, why="", next=0)
                    if idle == "pause" and x["next"] <= t:
                        x["next"] = t + m["every"]
                        self._beat(i, x, PAUSE, None, out)
                    continue
                if x["state"] in ("off", "pause"):
                    self._set(x, "wait")
                    x["next"] = 0
                if x["next"] > t + m["every"]:       # intervalle raccourci, ou horloge reculée
                    x["next"] = t
                if x["next"] <= t and i not in self.run and len(self.run) < MAX_RUN:
                    x["next"] = t + m["every"]
                    self.run[i] = threading.Thread(target=self._go, args=(i, sig, dict(m)), daemon=True)
                    self.run[i].start()
        if out:
            self.store.beat_add(out)

    def _go(self, i, sig, m):
        try:
            r = (None, None, "honeypot", None) if aimed(m["target"]) in self.avoid() else self.probe(m)
        except Exception as x:
            r = None, None, type(x).__name__, None
        self.done.put((i, sig, r))

    def wait(self):
        for t in list(self.run.values()):
            t.join(10)

    def _loop(self):
        while not self.stop.wait(1):
            try:
                self.tick()
            except Exception as x:
                print("surveillance :", type(x).__name__, flush=True)

    def start(self):
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(5)

    # --- lecture ---

    def _ups(self):
        t = self.clock()
        if not self.cache[0] <= t < self.cache[0] + 15:
            self.cache = t, (self.store.uptimes(int(t)), self.store.beat_days(int(t)), self.store.beat_usual(int(t)))
        return self.cache[1]

    def state(self):
        (ups, days, usual), out = self._ups(), []
        with self.lock:
            for i, m in dict(self.conf["monitors"]).items():
                x = self.items.get(i) or {"state": "wait", "since": 0, "ms": None, "why": "", "days": None, "life": None, "beats": []}
                u = usual.get(i)
                limit = None if u is None else round(max(2 * u, u + 20), 1)
                late = [b[1] for b in x["beats"] if b[0] == 1 and b[1] is not None][-3:]
                out.append({"id": i, "day": days.get(i) or [[None, None]] * 48, "usual": u, "limit": limit,
                            "slow": x["state"] == "up" and limit is not None and len(late) == 3 and min(late) > limit, **{k: m[k] for k in ("name", "kind", "target", "port", "every", "dev", "on", "pause")},
                            **{k: x[k] for k in ("state", "since", "ms", "why", "days", "life")}, "beats": [list(b) for b in x["beats"]],
                            "up": ups.get(i, {}).get("up", {"24": None, "168": None, "720": None}), "avg": ups.get(i, {}).get("avg")})
        return out

    def troubles(self, hours):
        """Coupures de toutes les sondes suivies, en cours ou finies depuis moins de `hours`."""
        return [r for r in self.store.incidents_since(int(self.clock()) - hours * 3600) if r["id"] in self.conf["monitors"]]

    def _facts(self, keep):
        with self.lock:
            return [{"id": i, "name": m["name"] or m["target"], "why": x["why"], "days": x["days"], "life": x["life"], "dev": m["dev"]}
                    for i, m in dict(self.conf["monitors"]).items() for x in [self.items.get(i)] if x and keep(m, x)]

    def down(self):
        return self._facts(lambda m, x: x["state"] == "down" and m["on"] and not m["pause"])

    def certs(self):
        return self._facts(lambda m, x: x["days"] is not None and m["on"] and not m["pause"])

    def detail(self, i, hours):
        if i not in self.conf["monitors"]:
            return None
        t = int(self.clock())
        a = t - hours * 3600
        rows = [(b["t"], b["s"], b["ms"], 1) for b in self.store.beats(i, a) if b["s"] < 2] if hours <= 48 else \
               [(h["h"] * 3600, h["up"] / h["n"], h["ms"] / h["up"] if h["up"] else None, h["n"]) for h in self.store.beat_hours(i, a // 3600)]
        size, box = max(1, -(-hours * 3600 // (POINTS - 1))), {}
        for u, up, ms, n in rows:
            b = box.setdefault((u - a) // size, [0, 0, 0, 0])
            b[0] += up * n; b[1] += n
            if ms is not None:
                b[2] += ms; b[3] += 1
        return {"id": i, "from": a, "to": t, "size": size, "incidents": self.store.incidents(i, a),
                "series": [[a + k * size, round(b[2] / b[3], 1) if b[3] else None, round(100 * b[0] / b[1], 2)] for k, b in sorted(box.items())]}
