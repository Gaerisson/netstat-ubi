"""Comportements inhabituels d'un appareil, comparés à ses propres habitudes. Sept jours d'observation avant le premier constat.

Ce sont des indices, pas des preuves : chaque constat reste « à vérifier ». La mémoire est bornée.
"""
from collections import OrderedDict, deque
from statistics import mean, pstdev

DAY = 86400
LEARN = 7 * DAY
FLOWS, QUERIES, BEATS = 5000, 1000, 40
LOCAL = {"local", "lan", "home", "internal", "intranet", "localdomain", "arpa", "test", "invalid", "localhost", "corp", "private"}
SECOND = {"co", "com", "org", "net", "gov", "gouv", "ac", "edu"}
CLOCKS = {53, 123, 853}         # horloge et noms : réguliers par nature
GO = 10 ** 9


def base(name):
    """Domaine principal : « a.b.exemple.co.uk » donne « exemple.co.uk ». Une adresse est rendue telle quelle."""
    p = name.split(".")
    if len(p) < 3 or ":" in name or p[-1].isdigit():
        return name
    return ".".join(p[-3 if len(p[-1]) == 2 and p[-2] in SECOND else -2:])


class Habits:
    """Appelé par Threats sous son verrou ; `check` lit l'historique hors verrou."""

    def __init__(self, threats):
        self.t, self.ready = threats, False
        self.known, self.old = set(), set()     # (appareil, destination) habituels ; appareils connus depuis plusieurs jours
        self.flows, self.missing = OrderedDict(), OrderedDict()

    def fw(self, e, now):
        """Connexion sortante passée."""
        src, p = e["src"], e["p"]
        if p == 25:
            self.t.store.habit(src, "25")
            if self.ready and (src, "25") not in self.known:
                self.t._note("spam", src, "warn", {"dst": e["dst"], "port": 25}, now)
        name = base(e.get("dom") or e["dst"])
        if not self.ready or not p or p in CLOCKS or (src, name) in self.known or src not in self.old:
            return
        q = self._slot(self.flows, (src, name, p), FLOWS, BEATS)
        if not q or now - q[-1] >= 10:          # plusieurs connexions ouvertes ensemble comptent pour un contact
            q.append(now)

    def missed(self, src, dom, now):
        """Domaine inexistant demandé par un appareil : une rafale de noms différents trahit un nom tiré au hasard."""
        b = base(dom)
        if not self.ready or "." not in b or b.rsplit(".", 1)[1] in LOCAL:
            return
        q = self._slot(self.missing, src, QUERIES, 400)
        q.append((now, b))
        while q[0][0] < now - 600:
            q.popleft()
        names = {x for _, x in q}
        if len(names) >= self.t.limits["dga"]:
            self.t._note("dga", src, "warn", {"count": len(names), "doms": sorted(names)[:5]}, now)

    @staticmethod
    def _slot(d, k, most, size):
        q = d.get(k)
        if q is None:
            q = d[k] = deque(maxlen=size)
            while len(d) > most:
                d.popitem(last=False)
        d.move_to_end(k)
        return q

    def check(self, ids):
        """ids : {identifiant de volume: adresse}. À appeler toutes les dix minutes environ."""
        st, now = self.t.store, self.t.clock()
        st.habit("", "on")
        dests, mails = st.habits("d"), st.habits("m")
        began = max(min(x.values(), default=now) for x in (dests, mails))
        old, first, users = now - DAY, {}, {}
        known = {k for k, h in mails.items() if h < old}
        for (dev, key), h in dests.items():
            b = base(key)
            first[dev] = min(h, first.get(dev, h))
            users.setdefault(b, set()).add(dev)
            if h < old:
                known.add((dev, b))
        volumes = self._volumes(st, ids, now)
        with self.t.lock:
            self.ready, self.known = began <= now - LEARN, known
            self.old = {d for d, h in first.items() if h <= now - 3 * DAY}
            for k in [k for k, q in self.flows.items() if q[-1] < now - DAY or k[:2] in known]:
                del self.flows[k]
            for (src, name, p), q in self.flows.items():
                if len(q) >= 12 and name not in self.t.normal and len(users.get(name, ())) < 2:
                    gaps = [b - a for a, b in zip(q, list(q)[1:])]
                    m = mean(gaps)
                    if 30 <= m <= 3600 and pstdev(gaps) < m / 10 and now - q[-1] < 2 * m + 600:
                        self.t._note("beacon", src, "warn", {"name": name, "dst": name, "port": p, "every": round(m), "count": len(q)}, now)
            for src, sent, usual in volumes:
                if sent > max(self.t.limits["exfil"], 5 * usual):
                    self.t._note("exfil", src, "warn", {"value": round(sent, 1), "usual": round(usual, 1)}, now)

    @staticmethod
    def _volumes(st, ids, now):
        """(adresse, Go envoyés sur 24 h, plus forte des sept journées précédentes) ; rien sans sept jours de mesures."""
        since = st.volume_since()
        if not ids or since is None or since / 1000 > now - LEARN:
            return []
        out = []
        for i, days in st.sent_days(8).items():
            if i in ids:
                out.append((ids[i], days.get(0, 0) / GO, max((v for d, v in days.items() if d), default=0) / GO))
        return out
