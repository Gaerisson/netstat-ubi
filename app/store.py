"""Mémoire récente, historique SQLite et compteurs. Toutes les méthodes sont sûres entre fils."""
import heapq
import json
import sqlite3
import threading
import time
from statistics import median
from collections import OrderedDict, deque
from .apps import app_of, talk
from .risk import risk as risk_of

COLS = "i t r k s b src sp dst p pr rule z redir dom sure ms cc n w a y x".split()
SCHEMA = """
create table if not exists ev(i integer primary key,t int,r int,k text,s text,b int,src text,sp int,dst text,p int,pr text,
 rule text,z text,redir int,dom text,sure int,ms real,cc text,n int,w text,a text,y text,x text);
create index if not exists ev_t on ev(t);
create index if not exists ev_src on ev(src,t);
create index if not exists ev_dst on ev(dst,t);
create index if not exists ev_open on ev(t) where s='in' and b=0;
create table if not exists hour(h int,k text,b int,n int,primary key(h,k,b)) without rowid;
create table if not exists vol(m int,id text,rx int,tx int,primary key(m,id)) without rowid;
create table if not exists roll(h int,dev text,k text,key text,b int,n int,primary key(h,dev,k,key,b)) without rowid;
create table if not exists metric(k text,t int,v real,primary key(k,t)) without rowid;
create table if not exists beat(id text,t int,s int,ms real,primary key(id,t)) without rowid;
create table if not exists beat_h(id text,h int,up int,n int,ms real,primary key(id,h)) without rowid;
create table if not exists incident(i integer primary key,id text,t int,end int,why text);
create table if not exists alert(i integer primary key,kind text,sev text,dev text,data text,t int,end int,ack int);
create table if not exists mute(kind text,dev text,until int,primary key(kind,dev)) without rowid;
create table if not exists threat(i integer primary key,kind text,src text,sev text,first int,last int,n int,data text,done int);
create table if not exists known(id text primary key,t int) without rowid;
create table if not exists checkup(id text primary key,t int,data text) without rowid;
create table if not exists finding(key text primary key,t int,last int,closed int,sev text,ok int,why text) without rowid;
"""
GROUP, HOLD, SETTLE, BIN = 2.0, 5.0, 3.0, 5   # HOLD : au-delà, une connexion qui insiste reprend une ligne en tête
DAY = 86400
WINDOW = 15            # minutes couvertes par les classements
AP_DAYS = 14       # une dizaine de mesures par borne et par minute : gardées moins longtemps
METRIC_DAYS = 35
VOL = 600              # tranches des volumes par appareil, en secondes
ROLL_DAYS = 8          # cumuls par application, type de communication et pays
ROLL_MAX = 60000       # cumuls en attente d'écriture au-delà desquels une destination nouvelle n'est plus comptée
BUDGET = 2.5           # secondes accordées au décompte exact d'une recherche


def _like(q):
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Store:
    def __init__(self, path, clock=time.time, max_bytes=1 << 30, memory=900, log_max=30000):
        self.path, self.clock, self.max_bytes, self.memory, self.log_max = path, clock, max_bytes, memory, log_max
        self.lock, self.dblock = threading.RLock(), threading.RLock()
        self.log = deque()              # (version, événement) : un événement regroupé y revient avec son nouveau compteur
        self.groups = OrderedDict()     # clé -> (dernier reçu, événement)
        self.nodom = {}                 # (source, destination) -> événements récents sans domaine
        self.pending = OrderedDict()    # événements pas encore écrits
        self.pending_max = 30000
        self.hour = {}
        self.vol, self.roll = {}, {}    # pas encore écrits : (tranche, appareil) -> [reçu, envoyé] ; (heure, appareil, k, clé, b) -> nombre
        self.keep = DAY                 # durée de conservation des événements, en secondes
        self.agg, self.bydev, self.mins = {}, {}, {}    # classements : total par clé, et part de chaque minute pour pouvoir la retirer
        self.meas = {}                  # (mesure, minute) -> [somme, nombre], écrit une fois la minute finie
        self.counts = {}                # tranche de 5 s -> sens -> [autorisé, bloqué]
        self.error, self.unsaved = None, 0
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.db.executescript("pragma journal_mode=wal;pragma synchronous=normal;pragma temp_store=memory;" + SCHEMA)
        have = [c[1] for c in self.db.execute("pragma table_info(ev)")]
        for c in ("w", "a", "y", "x"):
            if c not in have:
                self.db.execute(f"alter table ev add column {c} text")
        if "ack" not in [c[1] for c in self.db.execute("pragma table_info(alert)")]:
            self.db.execute("alter table alert add column ack int")
        now = clock()
        top = self.db.execute("select coalesce(max(i),0) from ev").fetchone()[0]
        # Numérotation calée sur l'horloge : elle reste croissante après un redémarrage, même sans relire le disque.
        self.last_i = self.v = max(top, int(now * 1000))
        self.floor = self.v
        rows = self.db.execute(f"select {','.join(COLS)} from ev where t>? order by i desc limit 5000", ((now - memory) * 1000,)).fetchall()
        for r in reversed(rows):
            e = dict(zip(COLS, r))
            self._count(e, e["n"])
            self._push(e)
        self.floor = self.v

    # --- écriture ---
    @staticmethod
    def _tag(e):
        """Application (a) d'après le domaine, type de communication (y) d'après le port puis l'application, risque (x)."""
        e["a"] = app_of(e["dom"])
        e["y"] = "dns" if e["k"] == "dns" else talk(e["p"], e["pr"], e["a"])
        e["x"] = risk_of(e)

    @staticmethod
    def _trace(e):
        """Trace d'une ouverture de port : écrite avant la décision du pare-feu, elle ne prouve pas que la connexion est entrée."""
        return e["s"] == "in" and not e["b"] and bool(e.get("redir")) and e["k"] != "dns"

    def _roll(self, e, n):
        h, b, dev = e["t"] // 3600000, 1 if e["b"] else 0, e["dst"] if e["s"] == "in" else e["src"]
        for k, key in (("a", e["a"]), ("y", e["y"] if e["k"] == "fw" else ""), ("c", ("i" if e["s"] == "in" else "o") + e["cc"] if e["cc"] and not self._trace(e) else ""),
                       ("d", (e["dom"] or e["dst"]) if e["k"] == "fw" and e["s"] == "out" else "")):
            if key:
                i = (h, dev, k, key, b)
                if k == "d" and i not in self.roll and len(self.roll) >= ROLL_MAX:
                    continue
                self.roll[i] = self.roll.get(i, 0) + n

    def _push(self, e):
        self.v += 1
        e["v"] = self.v
        self.log.append((self.v, e))
        old = (self.clock() - self.memory) * 1000
        while len(self.log) > self.log_max or (self.log and self.log[0][1]["r"] < old):
            self.floor = self.log.popleft()[0]

    def _count(self, e, n):
        c = self.counts.setdefault(e["t"] // (BIN * 1000), {}).setdefault(e["s"], [0, 0])
        c[1 if e["b"] else 0] += n
        self._tally(e, n)

    @staticmethod
    def _keys(e):
        b, dev = e["b"], e["dst"] if e["s"] == "in" else e["src"]
        trace = Store._trace(e)
        if e["cc"]:
            yield "world", ("t" if trace else "i" if e["s"] == "in" else "o") + e["cc"], dev
        if trace:
            pass        # ni autorisée ni bloquée : absente des classements
        elif e["s"] == "in":
            yield "att", e["src"], dev
            if e["cc"]:
                yield "geo", e["cc"], dev
        else:
            yield "dst", e["dom"] or e["dst"], dev
            yield "dev", dev, dev
        if b:
            yield "why", e["rule"], dev
        if e["k"] == "dns":
            yield "dns", "", dev
            if b:
                yield "ads", e["dom"], dev
        elif e["p"]:
            yield "port", f"{e['p']}/{e['pr']}", dev

    def _bump(self, minute, key, b, n, ms=None):
        mins = self.mins.setdefault(minute, {})
        for d, k in ((self.agg, key[:2]), (self.bydev.setdefault(key[2], {}), key[:2]), (mins, key)):
            c = d.get(k)
            if c is None:
                c = d[k] = [0, 0, 0., 0]
            c[b] += n
            if ms is not None:
                c[2] += ms
                c[3] += 1
            if c[0] + c[1] <= 0:
                del d[k]

    def _expire(self, now):
        for m in [m for m in self.mins if m <= now - WINDOW]:
            for (kind, key, dev), c in self.mins.pop(m).items():
                own = self.bydev.get(dev, {})
                for d in (self.agg, own):
                    a = d[kind, key]
                    for i in range(4):
                        a[i] -= c[i]
                    if a[0] + a[1] <= 0:
                        del d[kind, key]
                if not own:
                    self.bydev.pop(dev, None)

    def _tally(self, e, n):
        m = e["t"] // 60000
        for key in self._keys(e):
            self._bump(m, key, 1 if e["b"] else 0, n, e["ms"] if key[0] == "dns" else None)

    def panels(self, hide=(), top=8, limit=None):
        """Classements des 15 dernières minutes : [clé, autorisés, bloqués]. limit : pays acceptés en entrée, None si on l'ignore."""
        with self.lock:
            now = int(self.clock() // 60)
            self._expire(now)
            out = {}
            for (kind, key), c in self.agg.items():
                out.setdefault(kind, {})[key] = c
            for dev in hide:                    # les appareils masqués sont retranchés, le total n'est pas recalculé
                for (kind, key), c in self.bydev.get(dev, {}).items():
                    a = out[kind][key]
                    out[kind][key] = [x - y for x, y in zip(a, c)]
            dns = out.get("dns", {}).get("", [0, 0, 0., 0])
            last = sum(c[0] + c[1] for (kind, _, dev), c in self.mins.get(now - 1, {}).items() if kind == "dns" and dev not in hide)
            first = min(self.mins, default=now)
        best = lambda d: [[k, c[0], c[1]] for k, c in heapq.nlargest(top, d.items(), key=lambda x: x[1][0] + x[1][1]) if c[0] + c[1] > 0]
        world = {}
        for k, c in out.get("world", {}).items():
            if k[0] == "t" and (not limit or (k[1:] in limit["countries"]) != limit["allow"]):
                continue        # pays refusé, ou restriction inconnue : rien ne dit que la connexion est entrée
            w, at = world.setdefault(k[1:], [0, 0, 0, 0]), 2 if k[0] == "o" else 0
            w[at] += c[0]
            w[at + 1] += c[1]
        return {"min": max(1, now - first), "world": [[k, *c] for k, c in world.items() if sum(c) > 0], **{k: best(out.get(k, {})) for k in ("dst", "why", "geo", "ads", "att", "dev", "port")},
                "dns": {"a": dns[0], "b": dns[1], "ms": round(dns[2] / dns[3], 1) if dns[3] else None, "last": last}}

    def add(self, e):
        with self.lock:
            now = self.clock()
            e["t"] = min(e["t"], int(now * 1000) + 1000)
            for f in ("dom", "cc", "w"):
                e.setdefault(f, "")
            e.setdefault("sure", 0)
            e.setdefault("ms", None)
            self._tag(e)
            self._count(e, 1)
            self._roll(e, 1)
            h = (e["t"] // 3600000, e["k"], e["b"])
            self.hour[h] = self.hour.get(h, 0) + 1
            key = (e["k"], e["src"], e["dst"], e["p"], e["pr"], e["b"], e["rule"], e["dom"] if e["k"] == "dns" else "")
            g = self.groups.get(key)
            if g and now - g[0] <= GROUP and now - g[1]["r"] / 1000 <= HOLD:
                g[1]["n"] += 1
                self.groups[key] = (now, g[1])
                self.groups.move_to_end(key)
                g[1]["last"] = now
                if g[1]["i"] not in self.pending:
                    self.pending[g[1]["i"]] = g[1]
                self._push(g[1])
                return g[1]
            self.last_i += 1
            e["i"], e["n"], e["last"] = self.last_i, 1, now
            self.groups[key] = (now, e)
            while self.groups:
                k, (t, _) = next(iter(self.groups.items()))
                if now - t <= GROUP and len(self.groups) < 20000:
                    break
                del self.groups[k]
            if e["k"] == "fw" and e["s"] == "out" and not e["dom"]:
                self.nodom.setdefault((e["src"], e["dst"]), []).append(e)
            self.pending[e["i"]] = e
            while len(self.pending) > self.pending_max:
                self.pending.popitem(last=False)
                self.unsaved += 1
            self._push(e)
            return e

    def name_domain(self, src, ip, dom):
        """La réponse DNS peut être lue après la connexion qu'elle explique : on complète les 10 dernières secondes."""
        with self.lock:
            now = self.clock()
            for e in self.nodom.pop((src, ip), []):
                if now - e["r"] / 1000 < 10:
                    m, dev = e["t"] // 60000, e["src"]
                    if m in self.mins:
                        self._bump(m, ("dst", e["dst"], dev), e["b"], -e["n"])
                        self._bump(m, ("dst", dom, dev), e["b"], e["n"])
                    self._roll(e, -e["n"])
                    e["dom"], e["last"] = dom, now
                    self._tag(e)
                    self._roll(e, e["n"])
                    self.pending[e["i"]] = e
                    self._push(e)

    # --- lecture en mémoire ---
    @staticmethod
    def _out(e):
        return {k: e[k] for k in COLS if e.get(k) not in (None, "")}

    def since(self, v):
        with self.lock:
            if v < self.floor or v > self.v:
                return self.v, None
            seen = OrderedDict()
            for w, e in reversed(self.log):
                if w <= v:
                    break
                seen.setdefault(e["i"], e)
            return self.v, [self._out(e) for e in reversed(seen.values())]

    def snapshot(self, n):
        with self.lock:
            seen = OrderedDict()
            for _, e in reversed(self.log):
                seen.setdefault(e["i"], e)
                if len(seen) >= n:
                    break
            return self.v, [self._out(e) for e in reversed(seen.values())]

    def bins(self, last=181):
        with self.lock:
            k0 = int(self.clock() // BIN) - last
            for k in [k for k in self.counts if k < k0]:
                del self.counts[k]
            return {str(k): {s: list(c) for s, c in w.items()} for k, w in self.counts.items()}

    def last_dns(self):
        with self.lock:
            m = max((e["t"] for _, e in self.log if e["k"] == "dns"), default=0)
            return m

    # --- disque ---
    def flush(self, everything=False):
        with self.lock:
            now = self.clock()
            done = [e for e in self.pending.values() if everything or now - e["last"] > SETTLE]
            rows = [tuple(e.get(c) for c in COLS) for e in done]
            vers = [(e["i"], e["last"]) for e in done]
            hour, self.hour = self.hour, {}
            roll, self.roll = self.roll, {}
            vol, self.vol = self.vol, {}
            minute = int(now // 60)
            meas = [(k, t, c[0] / c[1]) for (k, t), c in self.meas.items() if everything or t < minute]
            for k in [k for k, l in self.nodom.items() if now - l[-1]["r"] / 1000 > 10]:
                del self.nodom[k]
        if not (rows or hour or roll or vol or meas or self.error):
            return
        try:
            with self.dblock, self.db:
                self.db.executemany(f"insert or replace into ev({','.join(COLS)}) values({','.join('?' * len(COLS))})", rows)
                self.db.executemany("insert into hour values(?,?,?,?) on conflict do update set n=n+excluded.n",
                                    [(*k, n) for k, n in hour.items()])
                self.db.executemany("insert into roll values(?,?,?,?,?,?) on conflict do update set n=n+excluded.n", [(*k, n) for k, n in roll.items() if n])
                self.db.executemany("insert into vol values(?,?,?,?) on conflict do update set rx=rx+excluded.rx,tx=tx+excluded.tx",
                                    [(*k, *v) for k, v in vol.items()])
                self.db.executemany("insert or replace into metric values(?,?,?)", meas)
            with self.lock:
                self.error = None
                for k, t, _ in meas:
                    if t < minute:
                        self.meas.pop((k, t), None)
                for i, last in vers:
                    e = self.pending.get(i)
                    if e and e["last"] == last:
                        del self.pending[i]
        except sqlite3.Error as x:
            with self.lock:
                self.error = str(x)[:120]
                for k, n in hour.items():
                    self.hour[k] = self.hour.get(k, 0) + n
                for k, n in roll.items():
                    self.roll[k] = self.roll.get(k, 0) + n
                for k, v in vol.items():
                    self._vol(k, *v)

    def used(self):
        with self.dblock:
            p = lambda n: self.db.execute("pragma " + n).fetchone()[0]
            return (p("page_count") - p("freelist_count")) * p("page_size")

    def purge(self):
        try:
            now = self.clock()
            with self.dblock:
                with self.db:
                    self.db.execute("delete from ev where t<?", (int((now - self.keep) * 1000),))
                    self.db.execute("delete from metric where t<?", (int(now // 60) - METRIC_DAYS * 1440,))
                    self.db.execute("delete from metric where k like 'ap_:%' and t<?", (int(now // 60) - AP_DAYS * 1440,))
                    self.db.execute("delete from alert where t<?", (int((now - 90 * DAY) * 1000),))
                    self.db.execute("delete from threat where last<?", (int((now - 90 * DAY) * 1000),))
                    self.db.execute("delete from vol where m<?", (int(now - METRIC_DAYS * DAY) // VOL,))
                    self.db.execute("delete from roll where h<?", (int(now - ROLL_DAYS * DAY) // 3600,))
                    self.db.execute("delete from hour where h<?", (int(now // 3600) - 720,))
                    self.db.execute("delete from beat where t<?", (int(now) - 2 * DAY,))
                    self.db.execute("delete from beat_h where h<?", (int(now - 90 * DAY) // 3600,))
                    self.db.execute("delete from incident where end<?", (int(now) - 90 * DAY,))
                    self.db.execute("delete from checkup where t<?", (int(now) - 90 * DAY,))
                    self.db.execute("delete from finding where closed<? and ok is null", (int(now) - 180 * DAY,))
                while self.used() > self.max_bytes:
                    with self.db:
                        n = self.db.execute("delete from ev where i in (select i from ev order by t limit max(500,(select count(*)/20 from ev)))").rowcount
                    if not n:
                        break
        except sqlite3.Error as x:
            self.error = str(x)[:120]

    def _read(self, sql, args=(), budget=None):
        """Lecture sur une connexion à part : elle n'attend jamais l'écriture en cours."""
        c = sqlite3.connect(self.path, timeout=5)
        try:
            c.row_factory = sqlite3.Row
            if budget:
                end = time.monotonic() + budget
                c.set_progress_handler(lambda: time.monotonic() > end, 20000)
            return [dict(r) for r in c.execute(sql, args)]
        finally:
            c.close()

    def search(self, q, b=None, s="", dev="", ips=(), limit=300, wan=(), hide=(), app="", talk="", cc="", pr="", port=None, since=None, risk="", src="", dst="", rule="", srcips=(), dstips=()):
        """Recherche dans l'historique ; since en secondes. « total » vaut None si le décompte dépasse le temps accordé."""
        w, a = ["t>?"], [int((self.clock() - min(since or self.keep, self.keep)) * 1000)]
        marks = lambda l: ",".join("?" * len(l))
        if b is not None:
            w.append("b=?"); a.append(int(b))
        if s == "fw":
            w.append("s<>'dns'")
        elif s:
            w.append("s=?"); a.append(s)
        devs = [d for d in (dev.split(",") if isinstance(dev, str) else dev) if d][:100]
        if devs:
            w.append(f"(src in ({marks(devs)}) or dst in ({marks(devs)}))"); a += devs * 2
        if wan:
            w.append(f"w in ({marks(wan)})"); a += wan
        exact = [(c, v) for c, v in (("a", app), ("y", talk), ("cc", cc.upper()), ("pr", pr.upper()), ("p", port)) if v]
        for c, v in exact:
            w.append(f"{c}=?"); a.append(v)
        if risk:
            w.append(f"substr(x,1,1) in ({marks(risk)})"); a += list(risk)
        # filtres de colonne : chacun cherche dans la sienne, noms d'appareils compris
        for v, cols, known in ((src, ("src",), srcips), (dst, ("dst", "dom"), dstips), (rule, ("rule",), ())):
            if v:
                known = list(known)[:100]
                w.append("(" + " or ".join([f"{c} like ? escape '\\'" for c in cols] + ([f"{cols[0]} in ({marks(known)})"] if known else [])) + ")")
                a += [_like(v)] * len(cols) + known
        hide = list(hide)[:300]
        if hide:
            w.append(f"src not in ({marks(hide)}) and dst not in ({marks(hide)})"); a += hide * 2
        if q.lower().startswith(("pays:", "country:")):
            w.append("cc=?"); a.append(q.split(":", 1)[1].strip().upper())
        elif q:
            cols = ["src", "dst", "rule", "dom"] + (["p"] if q.isdigit() else [])
            cond = [f"{c} like ? escape '\\'" for c in cols]
            a += [_like(q)] * len(cols)
            ips = list(ips)[:100]
            if ips:
                cond.append(f"src in ({marks(ips)}) or dst in ({marks(ips)})"); a += ips * 2
            w.append("(" + " or ".join(cond) + ")")
        where = " and ".join(w)
        # une recherche de texte lit la table dans l'ordre d'arrivée : bien plus rapide qu'un aller-retour par l'index
        table, by = ("ev not indexed", "i") if (q or exact or risk or src or dst or rule) and not devs and not since else ("ev", "t")
        rows = self._read(f"select {','.join(COLS)} from {table} where {where} order by {by} desc limit ?", [*a, limit])
        rows.sort(key=lambda r: -r["t"])
        if len(rows) < limit:
            tot = {"c": len(rows), "n": sum(r["n"] for r in rows)}
        else:
            try:
                tot = self._read(f"select count(*) c,coalesce(sum(n),0) n from {table} where {where}", a, BUDGET)[0]
            except sqlite3.OperationalError:
                tot = {"c": None, "n": None}
        return {"total": tot["c"], "n": tot["n"], "rows": [self._out(r) for r in rows]}

    # --- consommation, applications, types de communication, pays ---
    def _vol(self, key, rx, tx):
        c = self.vol.setdefault(key, [0, 0])
        c[0] += rx
        c[1] += tx

    def volume_add(self, rows):
        with self.lock:
            m = int(self.clock() // VOL)
            for i, rx, tx in rows:
                self._vol((m, i), rx, tx)

    def _vols(self, seconds, i=""):
        """Tranches entièrement comprises dans la période, disque et mémoire réunis."""
        m = int((self.clock() - seconds) // VOL)
        rows = [((r["m"], r["id"]), r["rx"], r["tx"]) for r in self._read("select * from vol where m>?" + (" and id=?" if i else ""), (m, i) if i else (m,))]
        with self.lock:
            return rows + [(k, *v) for k, v in self.vol.items() if k[0] > m and i in ("", k[1])]

    def volumes(self, seconds):
        """Octets par appareil sur la période : {appareil: [reçus, envoyés]}."""
        out = {}
        for (_, i), rx, tx in self._vols(seconds):
            c = out.setdefault(i, [0, 0])
            c[0] += rx
            c[1] += tx
        return out

    def volume_since(self):
        """Début de l'historique des volumes, en ms, ou None."""
        with self.lock:
            m = min((k[0] for k in self.vol), default=None)
        d = self._read("select min(m) m from vol")[0]["m"]
        m = min((x for x in (m, d) if x is not None), default=None)
        return None if m is None else m * VOL * 1000

    def volume_series(self, i, seconds, points, hide=()):
        step, g = max(1, -(-int(seconds) // VOL // points)), {}
        for (m, k), rx, tx in self._vols(seconds, i):
            if k not in hide:
                c = g.setdefault(m // step, [0, 0])
                c[0] += rx
                c[1] += tx
        return {"step": step * VOL * 1000, "points": [[t * step * VOL * 1000, *c] for t, c in sorted(g.items())]}

    def _rolls(self, k, seconds, devs=()):
        h, devs = int((self.clock() - seconds) // 3600), list(devs)[:100]
        got = {(r["dev"], r["key"], r["b"]): r["n"] for r in self._read(
            f"select dev,key,b,sum(n) n from roll where h>=? and k=? {'and dev in (' + ','.join('?' * len(devs)) + ')' if devs else ''} group by dev,key,b", [h, k, *devs])}
        with self.lock:
            for (t, dev, kind, key, b), n in self.roll.items():
                if t >= h and kind == k and (not devs or dev in devs):
                    got[dev, key, b] = got.get((dev, key, b), 0) + n
        return {x: n for x, n in got.items() if n > 0}

    def tops(self, k, seconds, devs=(), hide=(), top=40):
        """Classement par application (a), type (y) ou sens + pays (c) : [clé, autorisés, bloqués, appareils]. Compté par heure entière."""
        out = {}
        for (dev, key, b), n in self._rolls(k, seconds, devs).items():
            if dev not in hide:
                c = out.setdefault(key, [0, 0, set()])
                c[b] += n
                c[2].add(dev)
        return [[key, c[0], c[1], len(c[2])] for key, c in heapq.nlargest(top, out.items(), key=lambda x: x[1][0] + x[1][1])]

    def roll_since(self, k="d"):
        """Première heure comptée pour ce classement, en ms, ou None."""
        with self.lock:
            m = [i[0] for i in self.roll if i[2] == k]
        d = self._read("select min(h) h from roll where k=?", [k])[0]["h"]
        m = min(m + ([d] if d is not None else []), default=None)
        return None if m is None else m * 3600000

    def country(self, cc, seconds, hide=(), top=12):
        """Détail d'un pays sur la période : [autorisés, bloqués] par sens, traces d'ouverture de port (seen), puis classements. None si la lecture est trop longue."""
        hide = list(hide)[:300]
        w, a = "cc=? and t>?", [cc, int((self.clock() - min(seconds, self.keep)) * 1000)]
        if hide:
            m = ",".join("?" * len(hide))
            w, a = f"{w} and src not in ({m}) and dst not in ({m})", a + hide * 2
        try:
            rows = self._read(f"select s='in' i,b,src,dst,dom,a,p,pr,s='in' and not b and redir and k<>'dns' tr,sum(n) n,max(t) t from ev where {w} group by 1,2,3,4,5,6,7,8,9", a, BUDGET)
        except sqlite3.OperationalError:
            return None
        out, lists = {"in": [0, 0], "out": [0, 0], "seen": sum(r["n"] for r in rows if r["tr"]), "last": max((r["t"] for r in rows), default=None)}, {k: {} for k in ("devices", "apps", "dst", "src", "port")}
        for r in rows:
            if r["tr"]:
                continue
            out["in" if r["i"] else "out"][r["b"]] += r["n"]
            for k, key in (("devices", r["dst"] if r["i"] else r["src"]), ("apps", r["a"]), ("src", r["src"] if r["i"] else ""), ("dst", "" if r["i"] else r["dom"] or r["dst"]), ("port", f"{r['p']}/{r['pr']}" if r["p"] else "")):
                if key:
                    lists[k].setdefault(key, [0, 0])[r["b"]] += r["n"]
        return out | {k: [[key, *c] for key, c in heapq.nlargest(top, d.items(), key=lambda x: sum(x[1]))] for k, d in lists.items()}

    def main(self, k, seconds, top=4):
        """Clés principales de chaque appareil : {appareil: [clé, …]}."""
        out = {}
        for (dev, key, _), n in self._rolls(k, seconds).items():
            d = out.setdefault(dev, {})
            d[key] = d.get(key, 0) + n
        return {dev: heapq.nlargest(top, d, key=d.get) for dev, d in out.items()}

    # --- mesures, alertes, appareils connus ---
    def measure(self, values):
        with self.lock:
            m = int(self.clock() // 60)
            for k, v in values.items():
                if v is not None:
                    c = self.meas.setdefault((k, m), [0., 0])
                    c[0] += v
                    c[1] += 1

    def series(self, k, seconds, points):
        now = self.clock()
        t0 = int((now - min(seconds, METRIC_DAYS * DAY)) // 60)
        step = max(1, -(-int(seconds) // 60 // points))
        d = {r["t"]: r["v"] for r in self._read("select t,v from metric where k=? and t>=?", (k, t0))}
        with self.lock:
            d.update({t: c[0] / c[1] for (n, t), c in self.meas.items() if n == k and t >= t0})
        g = {}
        for t, v in d.items():
            g.setdefault(t // step, []).append(v)
        return {"step": step * 60000, "points": [[t * step * 60000, round(sum(l) / len(l), 3), round(max(l), 3)] for t, l in sorted(g.items())]}

    def alert_open(self, kind, sev, dev, data):
        with self.dblock, self.db:
            return self.db.execute("insert into alert(kind,sev,dev,data,t) values(?,?,?,?,?)",
                                   (kind, sev, dev, json.dumps(data, ensure_ascii=False), int(self.clock() * 1000))).lastrowid

    def alert_close(self, i):
        with self.dblock, self.db:
            self.db.execute("update alert set end=? where i=? and end is null", (int(self.clock() * 1000), i))

    def alert_ack(self, ids, on=True):
        with self.dblock, self.db:
            return sum(self.db.execute("update alert set ack=? where i=?", (int(self.clock()) if on else None, i)).rowcount for i in ids)

    def mute_set(self, kind, dev, until):
        with self.dblock, self.db:
            self.db.execute("delete from mute where until<=? or kind=? and dev=?", (int(self.clock()), kind, dev))
            if until:
                self.db.execute("insert into mute values(?,?,?)", (kind, dev, int(until)))

    def mutes(self):
        return {(r["kind"], r["dev"]): r["until"] for r in self._read("select * from mute where until>?", (int(self.clock()),))}

    def alert_tally(self, since):
        """Nombre d'alertes ouvertes depuis `since` (secondes), par gravité."""
        return {r["sev"]: r["n"] for r in self._read("select sev,count(*) n from alert where t>=? group by sev", (int(since * 1000),))}

    def alerts(self, limit=200):
        rows = self._read("select * from alert order by i desc limit ?", (limit,))
        return [{**r, "data": json.loads(r["data"])} for r in rows]

    def threat_put(self, r):
        v = (r["kind"], r["src"], r["sev"], r["first"], r["last"], r["n"], json.dumps(r["data"], ensure_ascii=False), r["done"])
        with self.dblock, self.db:
            return self.db.execute("insert or replace into threat(i,kind,src,sev,first,last,n,data,done) values(?,?,?,?,?,?,?,?,?)", (r["i"], *v)).lastrowid

    def threat_done(self, i, on):
        with self.dblock, self.db:
            return self.db.execute("update threat set done=? where i=?", (int(on), i)).rowcount > 0

    def check_put(self, i, data):
        """Dernier contrôle d'un appareil ; le précédent est remplacé."""
        with self.dblock, self.db:
            self.db.execute("insert or replace into checkup values(?,?,?)", (i, int(self.clock()), json.dumps(data, ensure_ascii=False)))

    def checks(self):
        return {r["id"]: {**json.loads(r["data"]), "t": r["t"]} for r in self._read("select * from checkup")}

    def finding_sync(self, rows):
        """Suit les constats du moment : ouvre, prolonge, rouvre, et clôt ceux qui ont disparu. Plus grave que ce qui
        avait été accepté, un constat redevient à traiter."""
        now, rows, rank = int(self.clock()), dict(rows), {"info": 0, "warn": 1, "bad": 2}
        with self.dblock, self.db:
            old = {r[0]: r[1:] for r in self.db.execute("select key,t,closed,sev,ok,why from finding").fetchall()}
            for k, sev in rows.items():
                t, closed, was, ok, why = old.get(k, (now, None, sev, None, None))
                if ok and rank[sev] > rank[was]:
                    ok = why = None
                self.db.execute("insert or replace into finding(key,t,last,closed,sev,ok,why) values(?,?,?,null,?,?,?)",
                                (k, now if closed else t, now, was if ok else sev, ok, why))
            self.db.executemany("update finding set closed=? where key=?", [(now, k) for k, v in old.items() if k not in rows and not v[1]])

    def finding_ok(self, k, sev, why):
        now = int(self.clock())
        with self.dblock, self.db:
            self.db.execute("insert into finding(key,t,last,sev,ok,why) values(?,?,?,?,?,?) on conflict(key) do update set sev=excluded.sev,ok=excluded.ok,why=excluded.why",
                            (k, now, now, sev, now, why))

    def finding_undo(self, k):
        with self.dblock, self.db:
            return self.db.execute("update finding set ok=null,why=null where key=? and ok is not null", (k,)).rowcount > 0

    def findings(self):
        return {r["key"]: dict(r) for r in self._read("select * from finding order by key")}

    def mean_fix(self, since):
        """Délai moyen, en secondes, entre l'apparition d'un constat et sa disparition ; None si rien n'a été corrigé."""
        return self._read("select avg(closed-t) v from finding where closed>=? and ok is null", (int(since),))[0]["v"]

    def threats(self, limit=300):
        rows = self._read("select * from threat order by sev='info',last desc limit ?", (limit,))
        return [{**r, "data": json.loads(r["data"])} for r in rows]

    def threat_count(self):
        """Constats à regarder : ni classés, ni simple bruit de fond."""
        return self._read("select count(*) n from threat where done=0 and sev<>'info'")[0]["n"]

    def risky(self):
        """Sorties à risque déjà vues, pour ne signaler que les nouvelles."""
        return [(r["src"], r["dst"], r["p"]) for r in self._read("select distinct src,dst,p from ev where k='fw' and s='out' and b=0 and x>='2' limit 20000", budget=5)]

    def exposed(self):
        """Connexions à risque passées sur 24 h, par appareil et par port ; le correspondant est le dernier vu."""
        return self._read("select src,dst,p,x,sum(n) n,max(t) t from ev where t>? and k='fw' and b=0 and x>='2' group by case s when 'in' then dst else src end,p,x order by t desc limit 100",
                          (int((self.clock() - DAY) * 1000),))

    def contacts(self, seconds):
        """Destinations sorties et noms demandés sur la période, une ligne chacun, du plus ancien au plus récent."""
        t, q = int((self.clock() - seconds) * 1000), "select k,src,{0} name,p,b,{1} nx,max(t) t from ev where t>? and k='{2}' {3} group by src,{0},b,nx"
        return sorted((dict(r) for a in (("dst", "0", "fw", "and s='out'"), ("dom", "z like '%NXDOMAIN'", "dns", ""))
                       for r in self._read(q.format(*a), (t,), budget=20)), key=lambda r: r["t"])

    def habit(self, dev, key):
        """Habitude d'un appareil qui n'est pas une destination (envoi de courriel…), gardée comme les classements."""
        with self.lock:
            i = (int(self.clock() // 3600), dev, "m", key, 0)
            self.roll[i] = self.roll.get(i, 0) + 1

    def habits(self, k):
        """{(appareil, clé): première heure vue, en secondes}, passages autorisés seulement."""
        out = {(r["dev"], r["key"]): r["h"] for r in self._read("select dev,key,min(h) h from roll where k=? and b=0 and n>0 group by dev,key", (k,), budget=20)}
        with self.lock:
            for (h, dev, kind, key, b), n in self.roll.items():
                if kind == k and not b and n > 0:
                    out[dev, key] = min(h, out.get((dev, key), h))
        return {x: h * 3600 for x, h in out.items()}

    def sent_days(self, days):
        """Octets envoyés par appareil et par journée glissante : {appareil: {0: dernières 24 h, 1: la veille…}}."""
        out, now = {}, int(self.clock() // VOL)
        for (m, i), _, tx in self._vols(days * DAY):
            d = out.setdefault(i, {})
            j = max(0, now - m) // (DAY // VOL)
            d[j] = d.get(j, 0) + tx
        return out

    def opened_at(self):
        h = self._read("select min(h) h from hour")[0]["h"]
        return h * 3600 if h else None

    # --- surveillance : battements (48 h), résumé par heure (90 jours), incidents ---

    def beat_add(self, rows):
        """rows : (sonde, seconde, code, ms) ; seuls 1 (joignable) et 0 (injoignable) comptent dans la disponibilité."""
        with self.dblock, self.db:
            self.db.executemany("insert or replace into beat values(?,?,?,?)", rows)
            self.db.executemany("insert into beat_h values(?,?,?,1,?) on conflict(id,h) do update set up=up+excluded.up,n=n+1,ms=ms+excluded.ms",
                                [(i, t // 3600, s, ms or 0) for i, t, s, ms in rows if s < 2])

    def beat_ids(self):
        return [r["id"] for r in self._read("select id from beat union select id from beat_h union select id from incident")]

    def beat_forget(self, ids):
        with self.dblock, self.db:
            for t in ("beat", "beat_h", "incident"):
                self.db.executemany(f"delete from {t} where id=?", [(i,) for i in ids])

    def beats(self, i, since, last=0):
        r = self._read("select t,s,ms from beat where id=? and t>=? order by t desc limit ?", (i, since, last or -1))
        return r[::-1]

    def beat_hours(self, i, since):
        return self._read("select h,up,n,ms from beat_h where id=? and h>=? order by h", (i, since))

    def uptime(self, i, since):
        r = self._read("select sum(up) up,sum(n) n from beat_h where id=? and h>=?", (i, since // 3600))[0]
        return round(100 * r["up"] / r["n"], 2) if r["n"] else None

    def uptimes(self, now):
        """Disponibilité de chaque sonde sur 24 h, 7 jours et 30 jours, et temps de réponse moyen sur 24 h."""
        out = {}
        for hours in (24, 168, 720):
            for r in self._read("select id,sum(up) up,sum(n) n,sum(ms) ms from beat_h where h>? group by id", ((now // 3600) - hours,)):
                x = out.setdefault(r["id"], {"up": {"24": None, "168": None, "720": None}, "avg": None})
                x["up"][str(hours)] = round(100 * r["up"] / r["n"], 2)
                if hours == 24 and r["up"]:
                    x["avg"] = round(r["ms"] / r["up"], 1)
        return out

    def beat_days(self, now, size=1800, n=48):
        """Les dernières 24 h de chaque sonde, par demi-heure : [temps de réponse moyen, disponibilité en %]."""
        first, out = now // size - n + 1, {}
        for r in self._read("select id,t/? k,sum(s) up,count(*) n,sum(case when s=1 then ms end) ms from beat where s<2 and t>=? group by id,k", (size, first * size)):
            if r["k"] - first < n:
                out.setdefault(r["id"], [[None, None] for _ in range(n)])[r["k"] - first] = [round(r["ms"] / r["up"], 1) if r["up"] and r["ms"] is not None else None, round(100 * r["up"] / r["n"], 1)]
        return out

    def beat_usual(self, now, least=6):
        """Temps de réponse habituel de chaque sonde : médiane des moyennes horaires sur 7 jours."""
        l = {}
        for r in self._read("select id,ms/up v from beat_h where h>? and up>0", (now // 3600 - 168,)):
            l.setdefault(r["id"], []).append(r["v"])
        return {i: round(median(v), 1) for i, v in l.items() if len(v) >= least}

    def incident_open(self, i, t, why):
        with self.dblock, self.db:
            return self.db.execute("insert into incident(id,t,why) values(?,?,?)", (i, t, why)).lastrowid

    def incident_close(self, n, t):
        with self.dblock, self.db:
            self.db.execute("update incident set end=? where i=? and end is null", (t, n))

    def incidents_open(self):
        return self._read("select i,id,t,why from incident where end is null")

    def incidents(self, i, since, limit=100):
        return self._read("select t,end,why from incident where id=? and (end is null or end>=?) order by t desc limit ?", (i, since, limit))

    def incidents_since(self, since, limit=200):
        return self._read("select id,t,end,why from incident where end is null or end>=? order by t desc limit ?", (since, limit))

    def first_seen(self, ids):
        """Appareils jamais vus. Au tout premier appel, tout le monde est considéré comme connu."""
        ids = [i for i in dict.fromkeys(ids) if i]
        with self.dblock, self.db:
            known = {r[0] for r in self.db.execute("select id from known")}
            new = [i for i in ids if i not in known]
            self.db.executemany("insert into known values(?,?)", [(i, int(self.clock() * 1000)) for i in new])
        return new if known else []

    def hours(self):
        return self._read("select h,k,sum(case b when 0 then n else 0 end) a,sum(case b when 1 then n else 0 end) b from hour group by h,k order by h,k")

    def opened(self):
        return self._read("select rule,p,sum(n) n,count(distinct src) ips,max(t) t from ev where t>? and s='in' and b=0 group by rule,p order by n desc limit 30",
                          (int((self.clock() - DAY) * 1000),))

    def inbound(self, limit=100):
        """Tentatives venues d'Internet sur 24 h, regroupées par source, service et règle ; les plus récentes d'abord."""
        return self._read("select src,cc,p,pr,dst,rule,b,redir,sum(n) n,min(t) t0,max(t) t from ev where t>? and s='in' group by src,cc,p,pr,dst,rule,b,redir order by t desc limit ?",
                          (int((self.clock() - DAY) * 1000), limit))

    def volume(self, days=7):
        """Volume Internet par jour, en Mo : estimé d'après le débit moyen de chaque minute."""
        t0 = int((self.clock() - days * DAY) // 60)
        d = {(r["k"], r["t"]): r["v"] for r in self._read("select k,t,v from metric where t>=? and (k like 'down:%' or k like 'up:%')", (t0,))}
        with self.lock:
            d.update({k: c[0] / c[1] for k, c in self.meas.items() if k[1] >= t0 and k[0].startswith(("down:", "up:"))})
        out = {}
        for (k, t), v in d.items():
            out.setdefault(time.strftime("%Y-%m-%d", time.localtime(t * 60)), [0., 0.])[k[0] == "u"] += v * 60 / 8
        return [[day, round(a), round(b)] for day, (a, b) in sorted(out.items())]

    def outgoing(self, ips):
        ips = list(ips)
        if not ips:
            return []
        return self._read(f"select src ip,b,sum(n) n,max(t) t from ev where src in ({','.join('?' * len(ips))}) and t>? and s='out' group by src,b order by n desc",
                          [*ips, int((self.clock() - DAY) * 1000)])

    def device(self, ips, top=12):
        """Fiche d'un appareil sur 24 h : destinations, services et activité par heure, [clé, autorisés, bloqués]."""
        t0 = int((self.clock() - DAY) * 1000)
        a = "sum(case b when 0 then n else 0 end) a,sum(case b when 1 then n else 0 end) b"
        w = f"from ev where src in ({','.join('?' * len(ips))}) and t>?"
        get = lambda key, more="", end=f"order by sum(n) desc limit {int(top)}": [[r["name"], r["a"], r["b"]] for r in self._read(f"select {key} name,{a} {w} {more} group by name {end}", [*ips, t0])]
        return {"dst": get("coalesce(nullif(dom,''),dst)"), "port": get("p||'/'||pr", "and k='fw' and p>0"), "hours": get("t/3600000", end="order by name")}

    def close(self):
        self.flush(True)
        try:
            with self.dblock:       # jamais pendant qu'un autre fil s'en sert
                self.db.close()
        except sqlite3.Error:
            pass
