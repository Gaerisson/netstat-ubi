"""Capture en cours : un fichier ouvert ou un flux reçu, son index en mémoire et son effacement. Une seule à la fois."""
import os
import secrets
import shutil
import threading
import time
from array import array

from ..apps import app_of
from . import decode as D
from .filter import Filter
from .flows import AGAIN, BACK, MOST, RESET, Book, follow
from .reader import Bad, Reader

ROOM, TOP = 100_000_000, 300_000          # octets et paquets au plus
MARGIN = 50_000_000                       # place laissée libre sur le disque
WAIT, KEEP, SHORT, LONG = 120, 3600, 10, 600
BINS, GRAINS, SHOWN = 120, 1200, 16_384
BUSY = ("reading", "waiting", "live")


class No(Exception):
    """Demande refusée : busy, empty, expired, format, size, space."""


def title(t):
    return "".join(c for c in str(t) if c.isprintable())[:80].strip()


class Capture:
    def __init__(self, folder, clock=time.time):
        self.folder, self.clock, self.lock = folder, clock, threading.RLock()
        self.room, self.top, self.most, self.run, self.file, self.where = ROOM, TOP, MOST, 0, None, ""
        self._reset()

    # --- vie de la capture ---
    def free(self):
        return shutil.disk_usage(self.folder).free

    def _reset(self, why=""):
        """Tout oublier et effacer le fichier ; les restes d'un arrêt brutal partent aussi."""
        self._shut()
        self.step, self.why, self.name, self.cut, self.tok, self.until = "none", why, "", "", "", 0
        self.run += 1
        self.size = self.vol = 0
        self.t0 = self.t1 = 0
        self.reader, self.book, self.kept, self.live = Reader(), Book(), None, False
        self.off, self.cap, self.wire, self.ts, self.link, self.flow, self.flag = (array(c) for c in "QIQqIIB")
        self.bins, self.grain = {}, 1000
        self.where = ""
        try:
            os.makedirs(self.folder, 0o700, exist_ok=True)
            for f in os.listdir(self.folder):
                if f.startswith("capture-") and f.endswith(".bin"):
                    os.remove(os.path.join(self.folder, f))
        except OSError:
            pass                          # encore ouvert ou dossier absent : nouvel essai au prochain passage

    def _shut(self):
        if self.file:
            try:
                self.file.close()
            except OSError:
                pass
        self.file = None

    def _begin(self, step, name, size):
        if self.step in BUSY:
            raise No("busy")
        if size > self.room:
            raise No("size")
        self._reset()
        if self.free() < size + MARGIN:
            raise No("space")
        self.step, self.name = step, title(name)

    def _create(self):
        self.where = os.path.join(self.folder, f"capture-{secrets.token_hex(6)}.bin")
        self.file = os.fdopen(os.open(self.where, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb", 0)

    def open(self, read, size, cut=False, name=""):
        """Lit un fichier entier ; read(n) rend au plus n octets."""
        with self.lock:
            self._begin("reading", name, size)
            run = self.run
        try:
            with self.lock:
                self._create()
            left = size
            while left:
                d = read(min(left, 65536))
                if not d:
                    raise No("format")    # envoi interrompu
                left -= len(d)
                if not self.feed(d, run) and self.run != run:
                    break                 # au-delà du nombre de paquets, le reste est lu sans être gardé
            with self.lock:
                if self.run != run:       # illisible, ou fermée pendant la lecture
                    raise No("format" if self.why == "format" else "empty")
                if self.step == "reading" and not self._end("open") or self.step == "none":
                    raise No("format")
                if self.why == "space":
                    raise No("space")
                if cut:
                    self.cut = self.cut if self.cut == "packets" else "size"
        except BaseException:
            with self.lock:
                if self.run == run:
                    self._reset()
            raise

    def arm(self, seconds, name=""):
        """Prépare une réception : jeton à usage unique, valable deux minutes."""
        with self.lock:
            self._begin("waiting", name, self.room)
            self.live, self.span, self.until = True, min(max(int(seconds), SHORT), LONG), self.clock() + WAIT
            self.tok = secrets.token_urlsafe(24)
            return self.tok

    def accept(self, tok):
        """L'expéditeur se présente : rend le numéro de la réception."""
        with self.lock:
            if self.step != "waiting" or self.clock() >= self.until or not secrets.compare_digest(str(tok).encode(), self.tok.encode()):
                raise No("expired")
            self._create()
            self.step, self.tok, self.until = "live", "", self.clock() + WAIT       # le temps de taper le mot de passe SSH
            return self.run

    def feed(self, d, run=None):
        """Ajoute des octets reçus. Faux : inutile de continuer."""
        with self.lock:
            if self.step not in ("reading", "live") or run not in (None, self.run):
                return False
            if d and self.step == "live" and not self.size:
                self.until = self.clock() + self.span
            more = d[:self.room - self.size]
            try:
                rest = memoryview(more)
                while rest:
                    rest = rest[self.file.write(rest):]
            except OSError:
                self._end("space")
                return False
            self.size += len(more)
            try:
                rows = self.reader.push(more)
            except Bad:
                self._end("format")
                return False
            for r in rows:
                if len(self.ts) >= self.top:
                    self.cut = "packets"
                    break
                self._add(*r)
            if len(more) < len(d):
                self.cut = self.cut or "size"
            if self.cut:
                self._end("full")
            return not self.cut

    def _add(self, off, cap, wire, ts, link, data):
        flow, flag = self.book.add(D.brief(data, link, wire), data, wire, ts)
        ts = min(max(ts, 0), 1 << 62)
        self.t0, self.t1 = (min(self.t0, ts), max(self.t1, ts)) if self.ts else (ts, ts)
        for a, v in ((self.off, off), (self.cap, cap), (self.wire, wire), (self.ts, ts), (self.link, link), (self.flow, flow), (self.flag, flag)):
            a.append(v)
        self.vol += wire
        b = self.bins.setdefault(ts // self.grain, [0, 0])
        b[0] += wire
        b[1] += 1
        while len(self.bins) > GRAINS:
            old, self.bins = self.bins, {}
            self.grain *= 2
            for k, (v, n) in old.items():
                b = self.bins.setdefault(k // 2, [0, 0])
                b[0] += v
                b[1] += n

    def _end(self, why):
        """Fin de la réception : ce qui est lisible reste. Faux si rien ne l'est."""
        if why != "format":
            try:
                self.reader.end()
            except Bad:
                why = "format" if self.size else "nothing"
        if why in ("format", "nothing"):
            self._reset(why)
            return False
        self._shut()
        self.step, self.why, self.until = "done", why, self.clock() + KEEP
        if not self.cut and (self.reader.cut or self.reader.dead):
            self.cut = "broken"
        return True

    def finish(self, why, run=None):
        with self.lock:
            if self.step == "live" and run in (None, self.run):
                self._end(why)

    def taking(self, run):
        """La réception est-elle toujours voulue ? L'expéditeur est coupé sinon."""
        with self.lock:
            return self.step == "live" and self.run == run

    def stop(self, why="stop"):
        with self.lock:
            if self.step == "waiting":
                self._reset()
            elif self.step == "live":
                self._end(why)

    def clear(self):
        with self.lock:
            self._reset()

    def tick(self):
        with self.lock:
            if not self.until or self.clock() < self.until:
                return
            if self.step == "live":
                self.stop("time")
            else:
                self._reset("late" if self.step == "waiting" else "hour")

    # --- lecture ---
    def state(self):
        with self.lock:
            s = {"state": self.step, "why": self.why, "name": self.name, "live": self.live, "n": len(self.ts), "size": self.size, "vol": self.vol, "cut": self.cut,
                 "left": max(0, round(self.until - self.clock())) if self.until else 0, "t0": self.t0, "t1": self.t1, "fmt": self.reader.fmt,
                 "flows": len(self.book.flows), "full": self.book.full, "room": self.room, "top": self.top, "protos": [], "curve": {"step": 0, "bins": []}}
            if not self.ts:
                return s
            seen = {}
            for f in self.book.flows:
                p = seen.setdefault(f.proto, [0, 0])
                p[0] += f.n + f.n2
                p[1] += f.v + f.v2
            s["protos"] = sorted(({"proto": k, "n": n, "vol": v} for k, (n, v) in seen.items()), key=lambda p: -p["vol"])
            low, high = min(self.bins), max(self.bins)
            by = (high - low) // BINS + 1
            bins = [[0, 0] for _ in range((high - low) // by + 1)]
            for k, (v, n) in self.bins.items():
                b = bins[(k - low) // by]
                b[0] += v
                b[1] += n
            s["curve"] = {"step": by * self.grain, "from": max(0, low * self.grain - self.t0), "bins": bins}
            return s

    def _some(self):
        if not self.ts:
            raise No("empty")

    def _match(self, text, label, flow):
        """Numéros des paquets retenus, None pour tous."""
        if not text.strip() and flow is None:
            return None
        key = (self.run, len(self.ts), text, flow)
        if not self.kept or self.kept[0] != key:
            f = Filter(text, label)
            ok = [flow in (None, x.id) and f.flow(self.book, x) for x in self.book.flows]
            if f.bits:
                rows = array("I", (i for i, x in enumerate(self.flow) if ok[x] and f.packet(self.flag[i])))
            else:
                rows = array("I", (i for i, x in enumerate(self.flow) if ok[x]))
            self.kept = key, rows
        return self.kept[1]

    def _data(self, f, i):
        f.seek(self.off[i])
        return f.read(self.cap[i])

    def list(self, text, start, count, at=None, flow=None, label=None):
        with self.lock:
            self._some()
            pick = self._match(text, label, flow)
            total = len(self.ts) if pick is None else len(pick)
            if at is not None:
                start = next((i for i in range(total) if self.ts[i if pick is None else pick[i]] - self.t0 >= at), max(0, total - 1))
            elif start < 0:
                start = max(0, total + start)
            rows = []
            with open(self.where, "rb") as f:
                for i in range(start, min(total, start + count)):
                    n = i if pick is None else pick[i]
                    g = self.flag[n]
                    rows.append({**D.line(self._data(f, n), self.link[n], self.wire[n]), "n": n, "t": self.ts[n] - self.t0, "size": self.wire[n], "flow": self.flow[n],
                                 "back": bool(g & BACK), "again": bool(g & AGAIN), "rst": bool(g & RESET)})
            return {"total": total, "start": start, "rows": rows}

    def packet(self, n):
        with self.lock:
            if not 0 <= n < len(self.ts):
                raise No("empty")
            with open(self.where, "rb") as f:
                d = self._data(f, n)
            return {**D.detail(d, self.link[n], self.wire[n]), "n": n, "t": self.ts[n] - self.t0, "ts": self.ts[n], "size": self.wire[n], "cap": self.cap[n],
                    "flow": self.flow[n], "back": bool(self.flag[n] & BACK), "hex": d[:SHOWN].hex()}

    def _public(self, f):
        r = self.book.public(f)
        return r | {"t0": r["t0"] - self.t0, "t1": r["t1"] - self.t0, "app": app_of(r["name"]) if r["name"] else ""}

    def flows(self, text, label=None, most=500):
        with self.lock:
            self._some()
            f = Filter(text, label)
            rows = [x for x in self.book.flows if f.flow(self.book, x, True)]
            rows.sort(key=lambda x: -(x.v + x.v2))
            return {"total": len(rows), "rows": [self._public(x) for x in rows[:most]], "points": self.book.points()}

    def follow(self, i):
        with self.lock:
            if not 0 <= i < len(self.book.flows) or not self.book.flows[i].a:
                raise No("empty")
            flow = self.book.flows[i]
            tcp = flow.l4 == "tcp"
            with open(self.where, "rb") as f:
                return {"flow": self._public(flow), **follow(self._rows(f, i, tcp), tcp, self.most)}

    def _rows(self, f, i, tcp):
        for n, x in enumerate(self.flow):
            if x != i:
                continue
            d = self._data(f, n)
            b, back = D.brief(d, self.link[n], self.wire[n]), self.flag[n] & BACK
            if tcp and b.flags & 2:
                yield back, b.seq + 1 & 0xffffffff, b"", 0
            elif b.size:
                yield back, b.seq if tcp else 0, d[b.off:b.end], max(0, b.size - (b.end - b.off))

    def path(self):
        with self.lock:
            self._some()
            return self.where
