"""Détections locales, à partir du journal du pare-feu : balayages, rafale entrante, sortie à risque jamais vue.

Rien n'est bloqué ici. Un constat par type et par source, prolongé tant qu'il dure ; la mémoire est bornée.
"""
import threading
import time
from collections import OrderedDict, deque
from .risk import ADMIN, SHARE

SCAN, SWEEP, MINUTE = 600, 300, 60          # fenêtres, en secondes
LIMITS = {"scan": 15, "sweep": 20, "inner": 20, "flood": 3000}
GAP = {"flood": 600, "risky": 1e12, "ips": 86400}       # silence au-delà duquel un même sujet redevient un nouveau constat
DAY = 86400
SOURCES, TRIES, KNOWN, OPEN = 4000, 400, 20000, 2000
ANSWER = {53, 80, 123, 443, 853}            # une réponse tardive de ces services arrive sur un port au hasard : ce n'est pas un balayage


class Threats:
    def __init__(self, store, clock=time.time, learn=DAY):
        self.store, self.clock, self.lock = store, clock, threading.Lock()
        self.limits, self.trust = dict(LIMITS), set()
        self.seen = OrderedDict()           # source -> essais récents (t, destination, port, passé)
        self.rate = deque()                 # entrées de la dernière minute : (t, source)
        self.open, self.dirty, self.new = OrderedDict(), {}, []
        self.known = OrderedDict()
        now = clock()
        try:
            pairs, since = store.risky(), store.opened_at() or now
            self.quiet = since + learn
        except Exception:                   # historique illisible ou trop long : on réapprend sans rien signaler
            pairs, self.quiet = (), now + 3600
        for k in pairs:
            self.known[k] = 1
        for r in reversed(store.threats(OPEN)):
            if r["kind"] == "risky":
                self.known[r["src"], r["data"].get("dst"), r["data"].get("port")] = 1
            elif r["last"] / 1000 > now - GAP.get(r["kind"], DAY):
                self.open[self._key(r["kind"], r["src"], r["data"])] = r

    @staticmethod
    def _key(kind, src, data):
        return kind, src, data.get("name", "")

    def _note(self, kind, src, sev, data, now, n=1):
        """Prolonge le constat ouvert, ou en ouvre un. Il n'est annoncé qu'à l'ouverture ou s'il s'aggrave."""
        key, ms = self._key(kind, src, data), int(now * 1000)
        r = self.open.get(key)
        if r and now - r["last"] / 1000 <= GAP.get(kind, DAY):
            worse, old = r["sev"] == "info" and sev != "info", r["data"]
            if "open" in data:
                data["open"] = sorted({*old.get("open", ()), *data["open"]})[:20]
            for k in ("count", "sources", "value"):
                if k in data:
                    data[k] = max(data[k], old.get(k, 0))
            r.update(last=ms, n=r["n"] + 1, data=data)
            if worse:
                r.update(sev=sev, done=0)
        else:
            worse = True
            r = self.open[key] = {"i": None, "kind": kind, "src": src, "sev": sev, "first": ms, "last": ms, "n": n, "data": data, "done": 0}
            while len(self.open) > OPEN:
                self.open.popitem(last=False)
        self.dirty[id(r)] = r
        if worse and sev != "info" and r not in self.new and len(self.new) < 50:
            self.new.append(r)

    def add(self, e):
        now = self.clock()
        with self.lock:
            if e["k"] == "ips":
                self._note("ips", e["src"], "info" if e["b"] else "warn", {"name": e["name"], "dst": e["dst"], "port": e["p"], "blocked": e["b"]}, now)
                return
            src, dst, p, way = e["src"], e["dst"], e["p"], e["s"]
            if e["k"] != "fw" or src in self.trust:
                return
            if way == "in":
                self._flood(src, now)
            if not p:
                return
            if way == "out" and not e["b"] and e["x"][:1] in ("2", "3"):
                self._risky(e, now)
            if way == "in" and e["sp"] in ANSWER and p >= 1024:
                return
            if way == "out" and p not in ADMIN and p not in SHARE:
                return
            self._sweeps(src, dst, p, way, not e["b"], now)

    def _flood(self, src, now):
        self.rate.append((now, src))
        while self.rate[0][0] < now - MINUTE or len(self.rate) > 60000:
            self.rate.popleft()
        n = len(self.rate)
        # le décompte des sources coûte : au seuil, puis toutes les 500 connexions
        if n >= self.limits["flood"] and (n == self.limits["flood"] or n % 500 == 0 or ("flood", "", "") not in self.open):
            self._note("flood", "", "bad", {"value": n, "sources": len({s for _, s in self.rate})}, now, n)

    def _risky(self, e, now):
        k = (e["src"], e["dst"], e["p"])
        if k in self.known:
            return
        self.known[k] = 1
        while len(self.known) > KNOWN:
            self.known.popitem(last=False)
        if now >= self.quiet:
            d = {"dst": e["dst"], "port": e["p"], "dom": e.get("dom", ""), "cc": e.get("cc", ""), "why": e["x"], "name": f"{e['dst']}:{e['p']}"}
            self._note("risky", e["src"], "warn", d, now)

    def _sweeps(self, src, dst, p, way, passed, now):
        q = self.seen.get(src)
        if q is None:
            q = self.seen[src] = deque(maxlen=TRIES)
            while len(self.seen) > SOURCES:
                self.seen.popitem(last=False)
        self.seen.move_to_end(src)
        q.append((now, dst, p, passed))
        while q[0][0] < now - SCAN:
            q.popleft()
        inner = way != "in"
        # vers l'extérieur, les ports varient naturellement : seules les adresses comptent
        ports = {x[2] for x in q if x[1] == dst or not inner} if way != "out" else ()
        dsts = {x[1] for x in q if x[2] == p and x[0] >= now - SWEEP}
        if len(ports) >= self.limits["scan"]:
            opened = sorted({x[2] for x in q if x[3]})[:20]
            d = {"count": len(ports), "ports": sorted(ports)[:20], "open": opened, "way": way}
            self._note("inner" if inner else "scan", src, "bad" if inner else "warn" if opened else "info", {**d, **({"dst": dst} if inner else {})}, now, len(q))
        elif len(dsts) >= self.limits["inner" if inner else "sweep"]:
            opened = [p] if any(x[3] for x in q if x[2] == p) else []
            d = {"count": len(dsts), "port": p, "open": opened, "way": way}
            self._note("inner" if inner else "sweep", src, "bad" if inner else "warn" if opened else "info", d, now, len(q))

    def take(self):
        """Écrit les constats modifiés et rend ceux qui méritent une alerte."""
        with self.lock:
            rows, self.dirty = list(self.dirty.values()), {}
            new, self.new = self.new, []
        for r in rows:
            r["i"] = self.store.threat_put(r)
        return new

    def done(self, i, on):
        with self.lock:
            for r in self.open.values():
                if r["i"] == i:
                    r["done"] = int(on)
        return self.store.threat_done(i, on)
