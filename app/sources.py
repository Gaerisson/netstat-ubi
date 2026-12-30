"""Sources : journal UniFi (syslog), journal AdGuard, états Home Assistant, pays. Lecture seule partout."""
import base64
import csv
import gzip
import ipaddress
import os
import queue
import socket
import threading
import time
from array import array
from bisect import bisect_right
from collections import OrderedDict, deque
from datetime import datetime
from functools import lru_cache
from urllib.parse import urlencode

from .dnstime import DnsTimes, about, spent
from .net import Client, code
from .parse import parse, threat


@lru_cache(20000)
def is_lan(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local
    except ValueError:
        return False


class Retry:
    """Cadence d'une source : période normale, puis 2 à 60 s en panne, et 10 min si les identifiants sont refusés."""

    def __init__(self, period):
        self.period, self.fails, self.error, self.last = period, 0, None, None

    def ok(self):
        self.fails, self.error, self.last = 0, None, time.time()
        return self.period

    def failed(self, x):
        self.fails += 1
        self.error = code(x)
        # Un service qui refuse nos identifiants bannit l'adresse après plusieurs échecs : on n'insiste pas.
        return 600 if self.error in ("auth", "cert", "2fa") else min(60, 2 ** self.fails)


class Poller:
    period = 1

    def __init__(self, period=None):
        self.retry = Retry(period or self.period)

    def loop(self, stop):
        wait = 0
        while not stop.wait(wait):
            try:
                self.poll()
                wait = self.retry.ok()
            except Exception as x:  # une source en panne ne doit jamais arrêter les autres
                wait = self.retry.failed(x)


class Domains:
    """Dernier domaine donné par AdGuard à un appareil pour une adresse IP."""

    def __init__(self, store, cap=30000, ttl=6 * 3600):
        self.store, self.cap, self.ttl, self.d, self.lock = store, cap, ttl, OrderedDict(), threading.Lock()

    def learn(self, client, ip, dom):
        with self.lock:
            self.d[client, ip] = (dom, time.time())
            self.d.move_to_end((client, ip))
            if len(self.d) > self.cap:
                self.d.popitem(last=False)
        self.store.name_domain(client, ip, dom)

    def get(self, client, ip):
        with self.lock:
            x = self.d.get((client, ip))
        return x[0] if x and time.time() - x[1] < self.ttl else ""


def _iso(s):
    # AdGuard donne des nanosecondes, que datetime ne lit pas.
    head, _, tail = s.partition(".")
    if tail:
        n = 0
        while n < len(tail) and tail[n].isdigit():
            n += 1
        head, frac, zone = head, float("0." + tail[:n]), tail[n:]
    else:
        frac, zone = 0.0, ""
    return datetime.fromisoformat((head + zone).replace("Z", "+00:00")).timestamp() + frac


REASON = {"FilteredBlackList": "dns:list", "FilteredBlockedService": "dns:service", "FilteredParental": "dns:parental",
          "FilteredSafeBrowsing": "dns:danger", "FilteredInvalid": "dns:invalid"}


class AdGuard(Poller):
    period = 3
    PAGES = 5

    def __init__(self, url, user, password, store, domains, fetch=None, period=None, pin="", on_pin=None, threats=None):
        super().__init__(period)
        auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.fetch = fetch or Client(url, {"Authorization": "Basic " + auth} if user else {}, pin=pin, on_pin=on_pin)
        self.store, self.domains, self.seen, self.missed = store, domains, OrderedDict(), 0
        self.start = max(store.last_dns() / 1000, time.time() - 900)
        self.first, self.threats, self.times, self.told = True, threats, DnsTimes(), (0, None)

    def about(self):
        """Réglages du serveur, relus toutes les cinq minutes au plus."""
        if not self.told[1] or time.monotonic() - self.told[0] > 300:
            self.told = (time.monotonic(), about(self.fetch))
        return self.told[1]

    def poll(self):
        new, older, joined = [], None, False
        for _ in range(self.PAGES):
            page = self.fetch("/control/querylog?" + urlencode({"limit": 100, **({"older_than": older} if older else {})}))
            data = page.get("data") or []
            for it in data:
                try:
                    q, t = it["question"], _iso(it["time"])
                    key = (it["time"], it["client"], q["name"], q["type"])
                except (KeyError, TypeError, ValueError):
                    continue
                if key in self.seen:
                    joined = True
                    continue
                if self.first and t <= self.start:
                    joined = True
                self.seen[key] = None
                self.times.add(t, it)
                if t > self.start:
                    new.append((t, it))
            older = page.get("oldest")
            if joined or len(data) < 100 or not older:
                joined = True
                break
        if not joined and not self.first:
            self.missed += 1
        while len(self.seen) > 5000:
            self.seen.popitem(last=False)
        self.first = False
        for t, it in sorted(new, key=lambda x: x[0]):
            self._emit(t, it)

    def _emit(self, t, it):
        q, reason, client = it["question"], str(it.get("reason") or ""), str(it["client"])[:64]
        b = int(reason.startswith("Filtered") and reason != "FilteredSafeSearch")
        dom = str(q["name"]).rstrip(".").lower()[:253]
        ms = spent(it)
        ms = None if ms is None else round(ms, 2)
        z = str(q["type"])[:10]
        rules = it.get("rules") or []
        if b and rules:
            z += " " + str(rules[0].get("text", ""))[:120]
        nx = it.get("status") == "NXDOMAIN"
        if nx:
            z += " NXDOMAIN"
        self.store.add({"t": int(t * 1000), "r": int(time.time() * 1000), "k": "dns", "s": "dns", "b": b, "src": client, "sp": None, "dst": "",
                        "p": 53, "pr": "DNS", "rule": REASON.get(reason, "dns:list") if b else "dns:ok", "z": z, "redir": 0,
                        "dom": dom, "sure": 1, "ms": ms})
        if self.threats:
            self.threats.dns(client, dom, b, nx)
        if not b:
            for a in it.get("answer") or []:
                if isinstance(a, dict) and a.get("type") in ("A", "AAAA") and isinstance(a.get("value"), str):
                    self.domains.learn(client, a["value"], dom)


def _num(v):
    try:
        x = float(v)
        return x if x == x and abs(x) != float("inf") else None
    except (TypeError, ValueError):
        return None


class HomeAssistant(Poller):
    """Repli quand la passerelle n'est pas lue directement : mêmes clés que Unifi.net, moins complètes."""
    period = 15

    def __init__(self, url, token, gateway="", aps=(), wifi=(), fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.fetch = fetch or Client(url, {"Authorization": "Bearer " + (token or "")}, timeout=10, pin=pin, on_pin=on_pin)
        self.gateway, self.aps, self.wifi, self.names, self.net = gateway, list(aps), list(wifi), {}, None

    def poll(self):
        st = {s["entity_id"]: s for s in self.fetch("/api/states") if s["entity_id"].startswith(("device_tracker.", "sensor."))}
        val = lambda e: _num(st[e]["state"]) if e in st else None
        names, clients = {}, {}
        # Un appareil parti peut garder une ancienne adresse : celui qui est présent passe en dernier et l'emporte.
        for e in sorted((e for e in st if e.startswith("device_tracker.")), key=lambda e: st[e]["state"] == "home"):
            a = st[e].get("attributes") or {}
            ip = a.get("ip")
            if not isinstance(ip, str) or not is_lan(ip):
                continue
            names[ip] = str(a.get("friendly_name") or a.get("name") or a.get("host_name") or ip)[:60]
            if st[e]["state"] != "home":
                continue
            rate = []
            for d in ("tx", "rx"):  # vu de l'appareil : « tx » est ce que le réseau lui envoie
                s = f"sensor.{e[15:]}_{d}"
                unit = (st[s].get("attributes") or {}).get("unit_of_measurement") if s in st else None
                v, k = val(s), {"MB/s": 8, "Mbit/s": 1, "kB/s": .008, "GB/s": 8000}.get(unit)
                rate.append(round(v * k, 3) if v is not None and k else None)
            clients[ip] = {"id": str(a.get("mac") or ip).lower(), "ip": ip, "name": names[ip], "wired": not a.get("essid"),
                           "ssid": str(a.get("essid") or "")[:40], "down": rate[0], "upl": rate[1]}
        gw = self.gateway or next((e[7:-19] for e in st if e.endswith("_google_wan_latency")), "")
        aps = self.aps or [e[7:-6] for e in st if e.startswith("sensor.") and e.endswith("_state") and e[7:-6] != gw and f"{e[:-6]}_clients" in st]
        self.net = {"gateway": {"name": self._name(st, gw), "cpu": val(f"sensor.{gw}_cpu_utilization"), "mem": val(f"sensor.{gw}_memory_utilization"),
                                "lat": val(f"sensor.{gw}_google_wan_latency")} if gw else {},
                    "wans": [], "switches": [], "clients": list(clients.values()), "aps": [self._ap(st, val, p) for p in aps],
                    "wifi": {w: int(n) for w in self.wifi if (n := val(f"sensor.{w}_clients")) is not None}, "vpn": None, "health": {}}
        if not self.net["wifi"]:
            for c in clients.values():
                if c["ssid"]:
                    self.net["wifi"][c["ssid"]] = self.net["wifi"].get(c["ssid"], 0) + 1
        self.names = names

    def _ap(self, st, val, p):
        up = str((st.get(f"sensor.{p}_state") or {}).get("state")).lower()
        return {"id": p, "name": self._name(st, p), "up": up == "connected" if up not in ("none", "unknown", "unavailable") else None,
                "n": int(val(f"sensor.{p}_clients") or 0), "cpu": val(f"sensor.{p}_cpu_utilization"), "mem": val(f"sensor.{p}_memory_utilization"), "radios": []}

    @staticmethod
    def _name(st, p):
        n = str(((st.get(f"sensor.{p}_state") or {}).get("attributes") or {}).get("friendly_name") or p.replace("_", " "))
        return n.removesuffix(" State").removesuffix(" state").removesuffix(" État")[:40]


class Geo:
    """Pays d'après une base DB-IP Lite locale (CSV début,fin,pays). Absente : fonction inactive."""

    def __init__(self, path):
        self.active, self.cc = False, []
        self.s4, self.e4, self.c4 = array("Q"), array("Q"), array("H")
        self.s6, self.e6, self.c6 = array("Q"), array("Q"), array("H")
        if path and os.path.isfile(path):
            self._load(path)

    def _load(self, path):
        ids, op = {}, gzip.open if path.endswith(".gz") else open
        with op(path, "rt", encoding="utf8", errors="replace", newline="") as f:
            for r in csv.reader(f):
                try:
                    a, b, cc = ipaddress.ip_address(r[0]), ipaddress.ip_address(r[1]), r[2][:2].upper()
                except (ValueError, IndexError):
                    continue
                if cc not in ids:
                    ids[cc] = len(self.cc)
                    self.cc.append("" if cc == "ZZ" else cc)
                s, e, c, sh = (self.s4, self.e4, self.c4, 0) if a.version == 4 else (self.s6, self.e6, self.c6, 64)
                s.append(int(a) >> sh); e.append(int(b) >> sh); c.append(ids[cc])
        self.active = bool(self.cc)

    def get(self, ip):
        if not self.active or is_lan(ip) and not ip.startswith("2001:db8"):
            return ""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        s, e, c, n = (self.s4, self.e4, self.c4, int(a)) if a.version == 4 else (self.s6, self.e6, self.c6, int(a) >> 64)
        i = bisect_right(s, n) - 1
        return self.cc[c[i]] if i >= 0 and n <= e[i] else ""


class Syslog:
    def __init__(self, store, domains, geo, senders=(), queue_max=20000, threats=None):
        self.threats = threats
        self.store, self.domains, self.geo, self.senders = store, domains, geo, set(senders)
        self.q = queue.Queue(queue_max)
        self.received = self.dropped = self.unknown = self.rejected = self.firewall = 0
        self.rejected_from = self.last = self.last_event = None
        self.delay, self.skew = 0, False
        self.api = {"n": 0, "refused": 0, "last": None}
        self.raw = deque(maxlen=500)     # dernières lignes brutes, en mémoire seulement

    def lines(self):
        return [{"at": int(t * 1000), "text": l, "tag": k} for t, l, k in reversed(list(self.raw))]

    def receive(self, raw, sender):
        if sender not in self.senders:
            self.rejected += 1
            self.rejected_from = sender
            return
        now = time.time()
        self.received += 1
        self.last = now
        try:
            self.q.put_nowait((now, raw))
        except queue.Full:
            self.dropped += 1

    def take(self, l, refused=0):
        """Événements venus de l'API, déjà lus ; rend le nombre de ceux que la file n'a pas pu prendre."""
        now, lost = time.time(), 0
        for e in l:
            try:
                self.q.put_nowait((now, e))
            except queue.Full:
                lost += 1
        self.api["n"] += len(l) - lost
        self.api["refused"] += refused
        if len(l) > lost:
            self.api["last"] = int(now * 1000)
        self.dropped += lost
        return lost

    def listen(self, port, stop):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.settimeout(1)
        s.bind(("0.0.0.0", port))
        while not stop.is_set():
            try:
                raw, a = s.recvfrom(4096)
            except (TimeoutError, OSError):
                continue
            self.receive(raw, a[0])
        s.close()

    def drain(self, block=0):
        try:
            item = self.q.get(timeout=block) if block else self.q.get_nowait()
            while True:
                self._one(*item)
                item = self.q.get_nowait()
        except queue.Empty:
            pass

    def _one(self, now, raw):
        if isinstance(raw, dict):
            return self._keep(raw) if raw.get("k") != "ips" else self.threats and self.threats.add(raw)
        line = raw.decode("utf8", "replace").strip("\r\n\0 ")
        e = parse(line, now)
        own = threat(line) if e is None and self.threats else None
        self.raw.append((now, line[:600], "threat" if own else "unknown" if e is None else "other" if e == "ignore" else "firewall"))
        if e is None:
            if own:
                return self.threats.add(own)
            self.unknown += 1
            return
        if e == "ignore":
            return
        self.firewall += 1
        self.last_event = now
        self.delay = max(0, now - e["t"] / 1000)
        self.skew = abs(now - e["t"] / 1000) > 300
        if self.skew:  # horloge ou fuseau de la passerelle décalé : l'heure de réception est la seule sûre
            e["t"], self.delay = int(now * 1000), 0
        self._keep(e)

    def _keep(self, e):
        e["k"] = "fw"
        e["dom"] = self.domains.get(e["src"], e["dst"]) if e["s"] == "out" else ""
        e["cc"] = self.geo.get(e["src"] if e["s"] == "in" else e["dst"])
        self.store.add(e)
        if self.threats:
            self.threats.add(e)

    def loop(self, stop):
        while not stop.is_set():
            try:
                self.drain(.5)
            except Exception:  # une ligne imprévue ne doit pas arrêter la lecture
                self.unknown += 1
