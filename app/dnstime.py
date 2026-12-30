"""Temps de réponse DNS : d'où vient la valeur affichée sur la carte en direct.

AdGuard Home note pour chaque demande le temps qu'il a mis à la traiter. Ce n'est pas un ping : une réponse
déjà en cache prend une fraction de milliseconde, une réponse demandée à un serveur extérieur prend l'aller-retour
jusqu'à lui. La carte affiche la moyenne de toutes ces durées sur quinze minutes ; ici, on la décompose.
"""
import math
import socket
import threading
import time
from collections import deque
from urllib.parse import urlsplit

WINDOW = 15                     # minutes, comme la carte (store.WINDOW)
STEPS = (1, 5, 10, 20, 50, 100)  # bornes des tranches, en ms ; la dernière est ouverte


def spent(it):
    """Durée notée par AdGuard, en ms ; None si absente ou illisible, pour ne jamais compter un faux zéro."""
    try:
        ms = float(it["elapsedMs"])
    except (KeyError, TypeError, ValueError):
        return None
    return ms if math.isfinite(ms) and ms >= 0 else None


def kind(it):
    """Qui a répondu : block, cache, own (AdGuard lui-même), up (serveur extérieur), any (version qui ne le dit pas)."""
    reason = str(it.get("reason") or "")
    if reason.startswith("Filtered") and reason != "FilteredSafeSearch":
        return "block"
    if it.get("cached"):
        return "cache"
    if it.get("upstream"):
        return "up"
    return "own" if "cached" in it else "any"


def server(up):
    """Serveur extérieur sans identifiant ni chemin : l'adresse d'un DNS chiffré peut contenir un code personnel."""
    up = str(up or "").rsplit("]", 1)[-1] if str(up or "").startswith("[/") else str(up or "")
    head, sep, rest = up.partition("://")
    if not sep:
        head, rest = "", up
    return (head + sep + rest.split("/")[0].split("?")[0].rsplit("@", 1)[-1])[:120]


def reach(url, connect=socket.create_connection, clock=time.perf_counter):
    """Aller-retour réseau jusqu'à AdGuard, en ms : le meilleur de trois. C'est l'équivalent d'un ping."""
    best = None
    try:
        u = urlsplit(url)
        at = (u.hostname, u.port or (443 if u.scheme == "https" else 80))
        for _ in range(3):
            t = clock()
            connect(at, timeout=2).close()
            ms = (clock() - t) * 1000
            best = ms if best is None else min(best, ms)
    except (OSError, ValueError):
        return None
    return round(best, 2)


class DnsTimes:
    def __init__(self, clock=time.time):
        self.clock, self.rows, self.lock = clock, deque(maxlen=20000), threading.Lock()

    def add(self, t, it):
        ms = spent(it)
        if ms is None:
            return
        q = it.get("question") or {}
        with self.lock:
            self.rows.append((t, ms, kind(it), server(it.get("upstream")), str(q.get("name") or "").rstrip(".").lower()[:253],
                              str(it.get("client") or "")[:64], str(q.get("type") or "")[:10]))

    def report(self, hide=()):
        since = self.clock() - WINDOW * 60
        with self.lock:
            rows = [r for r in self.rows if r[0] >= since and r[5] not in hide]
        n, kinds, ups = len(rows), {}, {}
        for _, ms, k, up, *_ in rows:
            c = kinds.setdefault(k, [0, 0]); c[0] += 1; c[1] += ms
            if k == "up":
                c = ups.setdefault(up, [0, 0, 0]); c[0] += 1; c[1] += ms; c[2] = max(c[2], ms)
        l, total = sorted(r[1] for r in rows), sum(r[1] for r in rows)
        at = lambda p: round(l[min(n - 1, int(n * p))], 2) if n else None
        hist = [[s, 0] for s in (*STEPS, None)]
        for ms in l:
            next(h for h in hist if h[0] is None or ms < h[0])[1] += 1
        slow = sorted(rows, key=lambda r: -r[1])[:10]
        return {"min": WINDOW, "since": int(min(r[0] for r in rows) * 1000) if n else None, "n": n, "sum": round(total, 1),
                "ms": round(total / n, 2) if n else None, "med": at(.5), "p95": at(.95), "max": at(1),
                "kinds": {k: [c, round(s, 1)] for k, (c, s) in kinds.items()},
                "ups": [[u, c, round(s / c, 1), round(m, 1)] for u, (c, s, m) in sorted(ups.items(), key=lambda x: -x[1][0])[:12]],
                "hist": hist,
                "slow": [{"t": int(t * 1000), "ms": round(ms, 1), "kind": k, "up": up, "dom": d, "client": c, "type": z} for t, ms, k, up, d, c, z in slow]}


def about(fetch):
    """Réglages d'AdGuard qui jouent sur ce temps, et sa propre moyenne. Ce qui manque reste à None."""
    def read(path):
        try:
            r = fetch(path)
            return r if isinstance(r, dict) else {}
        except Exception:       # version ancienne, accès refusé : la page se passe de ces lignes
            return {}
    s, d = read("/control/stats"), read("/control/dns_info")
    avg, n, size = s.get("avg_processing_time"), len(s.get("dns_queries") or []), d.get("cache_size")
    on = d.get("cache_enabled")
    return {"avg": round(avg * 1000, 1) if isinstance(avg, (int, float)) else None,
            "hours": (n * 24 if s.get("time_units") == "days" else n) or None,
            "cache": on if isinstance(on, bool) else size > 0 if isinstance(size, int) else None, "size": size,
            "mode": (d["upstream_mode"] or "load_balance") if "upstream_mode" in d else None, "optimistic": d.get("cache_optimistic")}
