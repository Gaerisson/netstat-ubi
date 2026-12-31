"""Boîte à outils : essais réseau lancés à la main, un seul à la fois.

Rien ne tourne tout seul ici. Balayage de ports, débit et réveil ne visent que des adresses privées.
"""
import html, ipaddress, json, os, re, select, socket, ssl, struct, threading, time

from .detect import opened
from .monitor import _sum, is_reply, open_ping, probe as sonde
from .scan import PRIVATE

COMMON = (21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 139, 143, 161, 389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636, 853, 873, 993, 995,
          1080, 1400, 1433, 1521, 1883, 1900, 2049, 2375, 2376, 3000, 3001, 3128, 3306, 3389, 4443, 5000, 5001, 5060, 5201, 5353, 5432, 5555,
          5900, 5985, 6379, 6443, 7000, 7443, 8000, 8001, 8006, 8008, 8009, 8080, 8081, 8086, 8088, 8089, 8090, 8095, 8096, 8123, 8291, 8443,
          8554, 8728, 8843, 8880, 8883, 8888, 8971, 9000, 9001, 9090, 9091, 9100, 9200, 9443, 10000, 11434, 27017, 32400, 51413, 62078)
TLS = {443, 636, 853, 993, 995, 4443, 6443, 7443, 8006, 8443, 8843, 8971, 9443}
MUTE = {515, *range(9100, 9108)}    # une imprimante imprimerait ce qu'on lui envoie
BATCH = 100
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}
NAMES = {v: k for k, v in TYPES.items()}
RCODE = {1: "dns_format", 2: "dns_failed", 3: "dns_unknown", 5: "dns_refused"}
HOPS, SILENT = 30, 6


class Stop(Exception):
    """Essai impossible, avec son motif."""


# --- ping et chemin ---

def ping(ip, halt, o, probe=sonde, wait=1):
    got, sent = [], 0
    for n in range(o["count"]):
        if n and halt.wait(wait) or halt.is_set():
            break
        ok, ms, err, _ = probe({"kind": "ping", "target": ip, "port": 0, "expect": "", "timeout": 2})
        if ok is None or err == "ping_denied":
            raise Stop(err)
        sent += 1
        if ok:
            got.append(ms)
        yield {"n": n + 1, "ms": ms if ok else None, "error": err, "lost": sent - len(got)}
    gaps = [abs(a - b) for a, b in zip(got, got[1:])]
    return {"sent": sent, "got": len(got), "loss": round(100 * (sent - len(got)) / sent, 1) if sent else None,
            "min": min(got, default=None), "avg": round(sum(got) / len(got), 1) if got else None, "max": max(got, default=None),
            "jitter": round(sum(gaps) / len(gaps), 1) if gaps else None}


def offender(d):
    """Message d'erreur ICMP rendu par Linux (sock_extended_err) : (routeur, type, code)."""
    if len(d) < 24:
        return None
    kind, code = d[5], d[6]
    fam = struct.unpack("=H", d[16:18])[0]
    if fam == socket.AF_INET:
        return socket.inet_ntoa(d[20:24]), kind, code
    if fam == socket.AF_INET6 and len(d) >= 40:
        return str(ipaddress.IPv6Address(d[24:40])), kind, code


def _hop(ip, ttl, wait):
    """Un pas du chemin : (routeur, délai, vrai si c'est la cible, None si quelqu'un refuse d'aller plus loin)."""
    if not hasattr(socket.socket, "recvmsg") or not hasattr(select, "poll"):
        raise OSError
    v6 = ":" in ip
    s = open_ping(socket.AF_INET6 if v6 else socket.AF_INET)
    with s:
        lvl = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP
        s.setsockopt(lvl, 25 if v6 else 11, 1)      # IPV6_RECVERR, IP_RECVERR
        s.setsockopt(lvl, socket.IPV6_UNICAST_HOPS if v6 else socket.IP_TTL, ttl)
        token, seq = os.urandom(32), struct.unpack(">H", os.urandom(2))[0]
        p = struct.pack(">BBHHH", 128 if v6 else 8, 0, 0, os.getpid() & 0xffff, seq) + token
        t, w = time.perf_counter(), select.poll()
        w.register(s, select.POLLIN | select.POLLERR)
        s.sendto(p[:2] + struct.pack(">H", _sum(p)) + p[4:], (ip, 0))
        while (left := wait - (time.perf_counter() - t)) > 0:
            for _, e in w.poll(left * 1000):
                ms = round((time.perf_counter() - t) * 1000, 1)
                if e & select.POLLERR:
                    for l, k, d in s.recvmsg(512, 512, 0x2000)[1]:      # MSG_ERRQUEUE
                        if l == lvl and k == (25 if v6 else 11) and (o := offender(d)):
                            return o[0], ms, False if o[1] == (3 if v6 else 11) else None
                elif is_reply(s.recv(2048), seq, token, v6):
                    return ip, ms, True
    return None, None, False


def trace(ip, halt, o, hop=_hop):
    quiet, n, end = 0, 0, False
    for ttl in range(1, HOPS + 1):
        if halt.is_set() or quiet == SILENT:
            break
        try:
            who, ms, end = hop(ip, ttl, 1.5)
        except OSError:
            raise Stop("trace_denied") from None
        n, quiet = ttl, 0 if who else quiet + 1
        yield {"ttl": ttl, "ip": who, "ms": ms}
        if end is not False:
            break
    return {"hops": n, "end": bool(end)}


# --- noms ---

def question(name, kind, ref):
    if kind == "PTR":
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    parts = [p.encode("idna") if not p.isascii() else p.encode() for p in name.rstrip(".").split(".")]
    if not all(0 < len(p) < 64 for p in parts) or sum(map(len, parts)) + len(parts) > 254:
        raise ValueError("target")
    return ref + struct.pack(">HHHHH", 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p for p in parts) + b"\0" + struct.pack(">HH", TYPES[kind], 1)


def _name(d, i):
    out, back, hops = [], None, 0
    while True:
        if i >= len(d):
            raise ValueError
        n = d[i]
        if n >= 0xc0:
            hops += 1
            if hops > 20 or i + 1 >= len(d):
                raise ValueError
            back = i + 2 if back is None else back
            i = (n & 63) << 8 | d[i + 1]
        elif n:
            out.append(_clean(d[i + 1:i + 1 + n], 63))
            i += 1 + n
        else:
            return ".".join(out), i + 1 if back is None else back


def _data(d, kind, i, n):
    r = d[i:i + n]
    if len(r) < n:
        raise ValueError
    if kind in (1, 28) and n == (4 if kind == 1 else 16):
        return str(ipaddress.ip_address(r))
    if kind in (2, 5, 12):
        return _name(d, i)[0]
    if kind == 15:
        return f"{r[0] << 8 | r[1]} {_name(d, i + 2)[0]}"
    if kind == 33:
        a, b, c = struct.unpack(">HHH", r[:6])
        return f"{a} {b} {c} {_name(d, i + 6)[0]}"
    if kind == 6:
        m, j = _name(d, i)
        return f"{m} {_name(d, j)[0]}"
    if kind == 16:
        out, j = b"", 0
        while j < n:
            out += r[j + 1:j + 1 + r[j]]
            j += 1 + r[j]
        return _clean(out, 600)
    return r[:64].hex()


def records(d):
    """Réponse DNS : (motif d'échec, enregistrements)."""
    try:
        _, flags, qd, an = struct.unpack(">HHHH", d[:8])
        i, out = 12, []
        for _ in range(qd):
            i = _name(d, i)[1] + 4
        for _ in range(an):
            i = _name(d, i)[1]
            kind, _, ttl, n = struct.unpack(">HHIH", d[i:i + 10])
            out.append({"type": NAMES.get(kind, str(kind)), "data": _data(d, kind, i + 10, n), "ttl": ttl})
            i += 10 + n
    except (struct.error, IndexError):
        raise ValueError from None
    code = flags & 15
    return RCODE.get(code, "answer") if code else "", out


def ask(server, q, port=53, wait=2):
    v6 = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(v6, socket.SOCK_DGRAM) as s:
        s.connect((server, port))
        s.send(q)
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            d = s.recv(4096)
            if len(d) >= 12 and d[:2] == q[:2] and d[2] & 0x80:
                break
        else:
            raise TimeoutError
    if not d[2] & 2:
        return d
    with socket.create_connection((server, port), wait) as s:       # réponse tronquée : la même en TCP
        s.sendall(struct.pack(">H", len(q)) + q)
        return _read(s, struct.unpack(">H", _read(s, 2))[0])


def dns(name, halt, o, ask=ask):
    seen = []
    for server in o["servers"]:
        if halt.is_set():
            break
        t, err, got = time.perf_counter(), "", []
        try:
            err, got = records(ask(server, question(name, o["type"], os.urandom(2))))
            seen.append((err, sorted(r["data"] for r in got)))
        except TimeoutError:
            err = "timeout"
        except ValueError:
            err = "answer"
        except OSError as x:
            err = "refused" if isinstance(x, ConnectionRefusedError) else "unreachable"
        yield {"server": server, "ms": round((time.perf_counter() - t) * 1000, 1), "error": err, "records": got}
    return {"same": all(s == seen[0] for s in seen)}


# --- ports ---

def ports(text):
    """« 22, 80, 8000-8100 » ; vide : les ports courants."""
    out = set()
    for p in filter(None, (x.strip() for x in str(text or "").split(","))):
        if not (m := re.fullmatch(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?", p)):
            raise ValueError("ports")
        a, b = int(m[1]), int(m[2] or m[1])
        if not 0 < a <= b < 65536:
            raise ValueError("ports")
        out.update(range(a, b + 1))
    return sorted(out or COMMON)


def _clean(b, most):
    s = b.decode("utf-8", "ignore") if isinstance(b, bytes) else b
    return " ".join("".join(c if c.isprintable() else " " for c in s).split())[:most]


def _web(ip, port, tls, wait):
    s = socket.create_connection((ip, port), wait)
    try:
        s.settimeout(wait)
        if tls:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)     # on identifie, on ne fait pas confiance
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s, server_hostname=ip)
        s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetStat\r\nAccept: */*\r\n\r\n".encode())
        d, end = b"", time.monotonic() + wait * 2
        try:
            while len(d) < 65536 and time.monotonic() < end and (x := s.recv(8192)):
                d += x
        except OSError:
            pass
        return d
    finally:
        s.close()


def identify(ip, port, mute=MUTE, wait=1.5):
    r = {"port": port, "kind": "", "title": "", "server": "", "text": ""}
    if port in mute:
        return r
    first = b""
    if port not in TLS:
        try:
            with socket.create_connection((ip, port), wait) as s:
                s.settimeout(.6)
                first = s.recv(512)
        except OSError:
            pass
        if first:
            return {**r, "text": _clean(first, 120)}
    for tls in ((True, False) if port in TLS else (False, True)):
        try:
            d = _web(ip, port, tls, wait)
        except OSError:
            continue
        if not d.startswith(b"HTTP/"):
            first = first or d
            continue
        head, _, body = d.partition(b"\r\n\r\n")
        if not tls and head[9:12] == b"400":        # souvent un port chiffré à qui l'on parle en clair
            first = first or head.split(b"\r\n")[0]
            continue
        t = re.search(rb"<title[^>]*>(.*?)</title", body, re.I | re.S)
        v = re.search(rb"^server:(.*)$", head, re.I | re.M)
        return {**r, "kind": "https" if tls else "http", "title": _clean(html.unescape(t[1].decode("utf-8", "ignore")), 120) if t else "",
                "server": _clean(v[1], 80) if v else ""}
    return {**r, "text": _clean(first, 120)}


def scan(ip, halt, o):
    todo, tried, n = o["ports"], 0, 0
    for i in range(0, len(todo), BATCH):
        if halt.is_set():
            break
        lot = todo[i:i + BATCH]
        for p in sorted(opened(ip, lot)):
            if halt.is_set():
                break
            n += 1
            yield identify(ip, p)
        tried += len(lot)
    return {"tried": tried, "open": n}


# --- réveil ---

def magic(mac):
    h = re.sub(r"[:.-]", "", str(mac or ""))
    if not re.fullmatch(r"[0-9a-fA-F]{12}", h) or int(h[:2], 16) & 1 or not int(h, 16):
        raise ValueError("mac")
    return b"\xff" * 6 + bytes.fromhex(h) * 16


def _cast(p, to):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(p, (to, 9))


def wake(ip, halt, o, send=_cast, probe=sonde, wait=3, tries=20):
    p, m = magic(o["mac"]), {"kind": "ping", "target": ip, "port": 0, "expect": "", "timeout": 1}
    before, _, err, _ = probe(m)
    if before is None:
        raise Stop(err)
    if before:
        return {"before": True, "awake": True}
    left = 0
    for to in ("255.255.255.255", str(ipaddress.ip_network(ip + "/24", strict=False).broadcast_address)):
        try:
            send(p, to)
            left += 1
        except OSError:
            pass
    if not left:
        raise Stop("wake_send")
    for n in range(tries):
        if halt.wait(wait):
            break
        ok = probe(m)[0]
        yield {"n": n + 1, "ok": bool(ok)}
        if ok:
            return {"before": False, "awake": True}     # seule la réponse de l'appareil fait foi
    return {"before": False, "awake": False}


# --- débit (client iperf3, TCP) ---

def _read(s, n):
    b = b""
    while len(b) < n:
        if not (x := s.recv(n - len(b))):
            raise ConnectionError
        b += x
    return b


def _say(s, d):
    b = json.dumps(d).encode()
    s.sendall(struct.pack(">I", len(b)) + b)


def _hear(s):
    n = struct.unpack(">I", _read(s, 4))[0]
    if n > 1 << 20:
        raise ValueError
    return json.loads(_read(s, n))


def speed(ip, halt, o, tick=1):
    """Suit le protocole d'iperf3 : le serveur annonce chaque étape par un octet."""
    cookie = os.urandom(18).hex().encode() + b"\0"
    back, lines, count, stop = o["reverse"], [], [0] * o["streams"], threading.Event()

    def pump(i, s):
        buf = memoryview(bytearray(1 << 17))
        try:
            while back or not stop.is_set():
                n = s.recv_into(buf) if back else s.send(buf)
                if not n:
                    return
                if not stop.is_set():
                    count[i] += n
        except OSError:
            pass

    ctrl = socket.create_connection((ip, o["port"]), 4)
    took = 0
    try:
        ctrl.settimeout(10)
        ctrl.sendall(cookie)
        theirs = {}
        while True:
            st = _read(ctrl, 1)[0]
            if st == 0xff:
                raise Stop("busy_there")
            if st in (0xfe, 11, 12):
                raise Stop("speed_refused")
            if st == 9:
                _say(ctrl, {"tcp": True, "omit": 0, "time": o["secs"], "num": 0, "blockcount": 0, "parallel": o["streams"], "len": 1 << 17,
                            "client_version": "3.17", **({"reverse": True} if back else {})})
            elif st == 10:
                for _ in range(o["streams"]):
                    s = socket.create_connection((ip, o["port"]), 4)
                    lines.append(s)
                    s.settimeout(10)
                    s.sendall(cookie)
            elif st == 2:
                for i, s in enumerate(lines):
                    threading.Thread(target=pump, args=(i, s), daemon=True).start()
                t0 = last = time.perf_counter()
                was = 0
                while (now := last) - t0 < o["secs"] - 1e-3 and not halt.wait(min(tick, o["secs"] - (now - t0))):
                    last, n = time.perf_counter(), sum(count)
                    yield {"t": round(last - t0, 1), "bps": round((n - was) * 8 / (last - now))}
                    was = n
                stop.set()
                took = time.perf_counter() - t0
                ctrl.sendall(b"\x04")
            elif st == 13:
                _say(ctrl, {"cpu_util_total": 0, "cpu_util_user": 0, "cpu_util_system": 0, "sender_has_retransmits": 0,
                            "streams": [{"id": 1 if not i else i + 2, "bytes": n, "retransmits": -1, "jitter": 0, "errors": 0, "omitted_errors": 0, "packets": 0,
                                         "omitted_packets": 0, "start_time": 0, "end_time": took} for i, n in enumerate(count)]})
                theirs = _hear(ctrl)
            elif st == 14:
                ctrl.sendall(b"\x10")
                break
        far = [s for s in theirs.get("streams", ()) if isinstance(s, dict)]
        n = sum(count) if back else sum(int(s.get("bytes", 0)) for s in far)
        again = sum(int(s.get("retransmits", -1)) for s in far) if back and theirs.get("sender_has_retransmits") == 1 else None
        return {"bytes": n, "secs": round(took, 1), "bps": round(n * 8 / took) if took else 0, "again": again, "reverse": back}
    finally:
        stop.set()
        for s in (*lines, ctrl):
            s.close()


# --- lancement ---

def _find(target):
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    try:
        l = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise Stop("dns") from None
    return min(l, key=lambda a: a[0] != socket.AF_INET)[4][0]


def _int(o, key, low, high, default):
    v = o.get(key, default)
    if type(v) is not int or not low <= v <= high:
        raise ValueError(key)
    return v


def _servers(o):
    l = o.get("servers")
    if not isinstance(l, list) or not 0 < len(l) <= 6:
        raise ValueError("servers")
    try:
        return list(dict.fromkeys(str(ipaddress.ip_address(x)) for x in l if isinstance(x, str) or 1 / 0))
    except (ValueError, ZeroDivisionError):
        raise ValueError("servers") from None


def _kind(o):
    if (t := o.get("type", "A")) not in TYPES:
        raise ValueError("type")
    return t


OPTIONS = {
    # 0 : en continu, jusqu'à l'arrêt ou au bout d'une heure
    "ping": lambda o: {"count": 3600 if type(o.get("count")) is int and not o["count"] else _int(o, "count", 1, 100, 10)},
    "trace": lambda o: {},
    "dns": lambda o: {"type": _kind(o), "servers": _servers(o)},
    "ports": lambda o: {"ports": ports(o.get("ports"))},
    "wake": lambda o: {"mac": o.get("mac"), "n": len(magic(o.get("mac")))},
    "speed": lambda o: {"port": _int(o, "port", 1, 65535, 5201), "secs": _int(o, "secs", 1, 30, 10), "streams": _int(o, "streams", 1, 8, 1),
                        "reverse": o.get("reverse") is True},
}
HOME = {"ports", "wake", "speed"}
KINDS = {"ping": ping, "trace": trace, "dns": dns, "ports": scan, "wake": wake, "speed": speed}


KEPT = 300      # essais d'un ping gardés à l'écran ; le bilan, lui, porte sur tous


class Toolbox:
    def __init__(self, kinds=KINDS, resolve=_find, avoid=tuple):
        self.kinds, self.resolve, self.avoid = kinds, resolve, avoid
        self.lock, self.halt, self.on = threading.Lock(), threading.Event(), False
        self.now = {"kind": "", "target": "", "ip": "", "rows": [], "sum": None, "error": "", "at": 0}

    def start(self, kind, o):
        if kind not in self.kinds:
            raise ValueError("kind")
        t = o.get("target")
        if not isinstance(t, str) or not re.fullmatch(r"[^\W_][\w.:-]{0,252}|::[\w.:]*", t := t.strip()):
            raise ValueError("target")
        opt = OPTIONS[kind](o)
        ip = t if kind == "dns" else self.resolve(t)
        if kind in HOME and not any(ipaddress.ip_address(ip) in n for n in PRIVATE):
            raise ValueError("private")
        if {ip, *opt.get("servers", ())} & set(self.avoid()):
            raise Stop("honeypot")
        with self.lock:
            if self.on:
                return False
            self.on, self.halt = True, threading.Event()
            self.now = {"kind": kind, "target": t, "ip": "" if kind == "dns" else ip, "rows": [], "sum": None, "error": "", "at": time.time()}
            threading.Thread(target=self._run, args=(self.kinds[kind], ip, opt, self.now, self.halt), daemon=True).start()
        return True

    def _run(self, gen, ip, opt, now, halt):
        try:
            g = iter(gen(ip, halt, opt))
            while True:
                try:
                    now["rows"].append(next(g))
                    if now["kind"] == "ping":
                        del now["rows"][:-KEPT]
                except StopIteration as x:
                    now["sum"] = x.value
                    break
        except Stop as x:
            now["error"] = x.args[0]
        except TimeoutError:
            now["error"] = "timeout"
        except ConnectionError as x:
            now["error"] = "refused" if isinstance(x, ConnectionRefusedError) else "closed"
        except OSError:
            now["error"] = "unreachable"
        except Exception:       # réponse inattendue d'en face : l'essai échoue, pas l'outil
            now["error"] = "answer"
        finally:
            with self.lock:
                now["stopped"] = halt.is_set()
                self.on = False

    def stop(self):
        self.halt.set()

    def state(self):
        with self.lock:
            return {"on": self.on, **self.now, "rows": list(self.now["rows"])}
