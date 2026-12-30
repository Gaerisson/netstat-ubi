"""Contrôles de sécurité réguliers : quand les lancer, sur qui, et suivi dans le temps de ce qu'ils trouvent.

Rien ne part tant qu'aucun sous-réseau n'est choisi. Les adresses pièges et les appareils exclus ne sont jamais sollicités.
"""
import ipaddress
import time

from .alerts import FOUND, Notifier, slot
from .audit import DAY, STALE, STATE, WEEK, fresh, merge
from .modules import checks

LATE = 6 * 3600     # une nuit manquée se rattrape le matin, pas en pleine journée
WARM = 600          # après un démarrage, délai avant de conclure de l'absence de quelque chose
RUN, GATE, SEEN, SENT = "-run", "-gate", "-seen", "-week"     # fiches réservées, à côté de celles des appareils


class Skip(Exception):
    """Contrôle refusé ; le premier argument est le code donné à l'écran."""


def due(now, last, hour, every=24):
    """Un passage est-il à faire ? `last` : début du dernier ; toutes les `every` heures, à partir de `hour`."""
    t = time.localtime(now)
    at = lambda back: time.mktime((t.tm_year, t.tm_mon, t.tm_mday - back, hour, 0, 0, 0, 0, -1))
    s = at(0) if at(0) <= now else at(1)
    if every < 24:
        s += (now - s) // (every * 3600) * every * 3600
    return last < s - max(0, every - 24) * 3600 and now - s < LATE


class Auditor:
    def __init__(self, app):
        self.app, self.checks, self.upnp, self.tried, self.tracked, self.sent = app, checks.Checks(), checks.upnp, 0, 0, None

    # --- lancement ---
    def _nets(self):
        return [ipaddress.ip_network(n) for n in self.app.conf["audit"]["nets"]]

    def refusal(self, c, traps):
        """Pourquoi cet appareil ne sera pas contrôlé ; vide s'il peut l'être."""
        if not c["ip"] or not any(ipaddress.ip_address(c["ip"]) in n for n in self._nets()):
            return "outnet"
        return "nocheck" if c["nocheck"] else "honeypot" if c["ip"] in traps else ""

    def start(self, who=None, force=False):
        """Contrôle un appareil, ou tous ceux présents. Faux si un passage est déjà en cours."""
        if not self._nets():
            raise Skip("nonet")
        traps, err = self.app.honeypots()
        if err and not force:
            raise Skip("honeypot_unknown")
        l = self.app.net()["clients"]
        if who is not None:
            l = [c for c in l if c["id"] == who]
            if not l:
                raise ValueError("id")
            if why := self.refusal(l[0], traps):
                raise Skip(why)
        else:
            l = [c for c in l if c["on"] and not self.refusal(c, traps)]
        t, old, st = time.time(), self.app.store.checks(), self.app.store

        def each(i, ip, r):
            was = old.get(i) or {}
            new = merge(was, r, time.time())
            if r and r["up"] and was.get("seen"):
                new["prev"] = {"t": was["seen"], "open": was["open"]}
            st.check_put(i, new)

        def end(complete):
            if complete:
                st.check_put(GATE, {"upnp": self._gate(traps)})     # adresse qui a répondu, "" si aucune
                st.check_put(RUN, {"at": int(t), "n": len(l)})
            self.tracked = 0        # le suivi reprend au prochain tour
        ok = self.checks.start([(c["id"], c["ip"]) for c in l], each, None if who else end, **({"ports": checks.WIDE} if self.app.conf["audit"]["ports"] == "wide" else {}))
        if ok and who is None:
            self.tried = t
        return ok

    def _gate(self, traps):
        """UPnP sur la passerelle. Son adresse connue peut être celle côté Internet : la première de chaque réseau est essayée aussi."""
        ip = (self.app.net().get("gateway") or {}).get("ip") or ""
        l = [ip] if ip and any(ipaddress.ip_address(ip) in n for n in self._nets()) else []
        return next((i for i in dict.fromkeys(l + [str(n[1]) for n in self._nets() if n.num_addresses > 2]) if i not in traps and self.upnp(i)), "")

    def loop(self, stop):
        while not stop.wait(60):
            self.app._guard(self.step)

    def step(self):
        now, c = time.time(), self.app.conf["audit"]
        last = (self.app.store.checks().get(RUN) or {}).get("at", 0)
        if c["on"] and c["nets"] and not self.checks.on and due(now, max(last, self.tried), c["hour"], c["every"]):
            try:
                self.start()
            except Skip:
                pass            # pièges illisibles : nouvel essai à la prochaine minute
        if now - self.tracked >= 3600 and not self.checks.on:
            self.track()

    def whole(self):
        """Assez de recul et une image complète du réseau ? Sinon tout paraîtrait corrigé."""
        a = self.app
        return time.time() - a.t0 >= WARM and (not a.conf["unifi"]["enabled"] or a.net()["fresh"])

    def track(self):
        """Retient quels constats sont là, pour savoir combien de temps chacun met à disparaître, et la note du moment."""
        a = self.app
        if not self.whole():
            return
        r, old, now = a.audit(), a.store.findings(), time.time()
        first = not old and SEEN not in a.store.checks()        # tout premier bilan : rien n'est nouveau
        a.store.finding_sync([(x["key"], x["sev"]) for x in r["find"] if x["k"] not in STATE | {"mix"}])
        a.store.measure({"score": r["score"]})
        a.store.check_put(SEEN, {})
        self.tracked = now
        back = lambda k: k in old and (not old[k]["closed"] or now - old[k]["closed"] < DAY)      # déjà connu, ou à peine disparu
        if not first:
            a.alerts.found([x for x in r["find"] if x["k"] in FOUND and x["sev"] != "info" and "ok" not in x and not back(x["key"])])

    def weekly(self, now=None):
        """Résumé de la semaine, une seule fois, même après un redémarrage."""
        a, now = self.app, now or time.time()
        c, st = a.conf["alerts"], a.store
        if not c["weekly"]["on"] or not any(x["on"] and Notifier.ready(x) for x in c["channels"].values()):
            return
        if self.sent is None:
            self.sent = (st.checks().get(SENT) or {}).get("at", 0)
        t = slot(c["weekly"], self.sent, now)
        if not t or not self.whole():
            return
        r, n = a.audit(), st.alert_tally(now - WEEK)
        self.sent = t
        st.check_put(SENT, {"at": int(t)})
        a.notifier("weekly", "info", {**{s: n.get(s, 0) for s in ("bad", "warn", "info")}, "score": "–" if r["score"] is None else r["score"], "threats": st.threat_count(),
                                      "open": sum(x["sev"] != "info" and "ok" not in x and x["k"] != "wait" for x in r["find"])}, False)

    # --- lecture ---
    def kpi(self, find, checks, clients, threats):
        now, st = time.time(), self.app.store
        hours = [r for r in st.hours() if r["k"] == "dns" and r["h"] > now // 3600 - 24]
        dns, l = sum(r["a"] + r["b"] for r in hours), [c for c in clients if c["ip"]]
        seen = [d for c in l if (d := checks.get(c["id"])) and now - d.get("seen", 0) < STALE]
        return {"trend": st.series("score", 30 * DAY, 30), "fix": st.mean_fix(now - 30 * DAY), "known": len(l),
                "open": {s: sum(x["sev"] == s and "ok" not in x and x["k"] != "wait" for x in find) for s in ("bad", "warn", "info")},
                "checked": len(seen) or None, "ports": sum(len(fresh(d, now)) for d in seen) if seen else None,
                "dns": sum(r["b"] for r in hours) / dns if dns else None,
                "threats": sum(r["last"] > (now - WEEK) * 1000 and r["sev"] != "info" for r in threats)}

    def state(self, checks):
        c = self.app.conf["audit"]
        return {**self.checks.state(), "last": (checks.get(RUN) or {}).get("at"), "night": c["on"], "hour": c["hour"], "every": c["every"], "ports": c["ports"], "nets": c["nets"]}

    def opened(self):
        """Ports trouvés ouverts sur chaque appareil déjà contrôlé."""
        l, now = self.app.store.checks(), time.time()
        rows = {i: {"open": d["open"], "new": fresh(d, now), "seen": d["seen"], "up": d["up"]} for i, d in l.items() if d.get("seen")}
        return {"rows": rows, "run": self.state(l)}
