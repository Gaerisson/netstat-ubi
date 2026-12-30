"""Portainer : conteneurs de chaque environnement, leur état et leurs ports ; démarrer, arrêter, redémarrer et journaux sur demande."""
import calendar
import re
import socket
import time
from urllib.parse import quote, urlsplit

from ..gate import Refus
from ..net import Client, HttpError, Motif, code
from ..sources import Poller

DOCKER, EDGE = (1, 2, 4), (4, 7)
INFO = 600                  # secondes entre deux lectures du système
VERBS = {"start": "start", "stop": "stop?t=10", "restart": "restart?t=10"}
EVERY, BUDGET = 12 * 3600, 10          # une image est redemandée à son registre deux fois par jour, sans retenir une lecture plus de dix secondes


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else ""


def _own(c, me):
    """Conteneur dont l'arrêt couperait l'outil lui-même, ou Portainer, seul moyen de le relancer."""
    img = _s(c.get("Image"))
    if "netstat-ubi" in img or me and _s(c.get("Id")).startswith(me):
        return "netstat"
    return "portainer" if re.search(r"(^|/)portainer/(portainer|agent)", img) else ""


def lines(raw):
    """Journal Docker : trames de huit octets d'en-tête, ou texte brut quand le conteneur a un terminal."""
    out, parts = [], []
    if re.match(rb"[\0-\2]\0\0\0", raw):
        while len(raw) > 8:
            n = int.from_bytes(raw[4:8], "big")
            parts.append((raw[0] == 2, raw[8:8 + n]))
            raw = raw[8 + n:]
    elif raw:
        parts = [(False, raw)]
    for err, x in parts:
        for l in x.decode("utf8", "replace").splitlines():
            l = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f]", "", l)
            m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)[.\d]*Z ?", l)
            text = l[m.end():] if m else l
            if text.strip():
                out.append({"at": calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")) if m else None, "err": err, "text": text[:2000]})
    return out


def _box(c):
    """Seuls ces champs sortent : les étiquettes et les réglages d'un conteneur peuvent porter des mots de passe."""
    ports, img, lab = {}, _s(c.get("Image")), c.get("Labels")
    for p in c.get("Ports") or []:
        if isinstance(p, dict) and isinstance(p.get("PublicPort"), int):
            k = p["PublicPort"], p.get("PrivatePort"), _s(p.get("Type"), 5)
            local = _s(p.get("IP")).startswith("127.") or p.get("IP") == "::1"
            ports[k] = ports.get(k, True) and local
    h = re.search(r"\((healthy|unhealthy|health: starting)\)", _s(c.get("Status")))
    return {"id": _s(c.get("Id"), 12), "name": _s((c.get("Names") or [""])[0]).lstrip("/"), "image": img[7:19] if img.startswith("sha256:") else img,
            "state": _s(c.get("State"), 20), "since": _s(c.get("Status")), "health": h[1].split()[-1] if h else "",
            "stack": _s(lab.get("com.docker.compose.project") or lab.get("com.docker.stack.namespace")) if isinstance(lab, dict) else "",
            "ports": [{"port": a, "to": b, "type": t, "local": l} for (a, b, t), l in sorted(ports.items(), key=lambda x: x[0][0])]}


def _host(*urls):
    """Première adresse lisible ; un environnement « unix:// » tourne sur la machine de Portainer, donnée en dernier."""
    for u in urls:
        if isinstance(u, str) and u and not u.startswith(("unix:", "npipe:")):
            try:
                if h := urlsplit(u if "://" in u else "//" + u).hostname:
                    return h[:200]
            except ValueError:
                pass
    return ""


class Portainer(Poller):
    period = 60

    def __init__(self, url, key, fetch=None, period=None, pin="", on_pin=None, updates=True, me=None):
        super().__init__(period)
        self.url, self.key, self.on_pin, self.updates = url, key, on_pin, updates
        me = socket.gethostname() if me is None else me
        self.me = me if re.fullmatch(r"[0-9a-f]{12}", me) else ""        # Docker donne au conteneur le début de son identifiant pour nom
        self.local, self.remote, self.sys = {}, {}, {}
        self.fetch, self.net = fetch or Client(url, {"X-API-Key": key}, pin=pin, on_pin=on_pin), None

    def _ask(self, method, env, path):
        """À part de la lecture régulière : un arrêt peut prendre dix secondes et ne doit pas la retenir."""
        c = Client(self.url, {"X-API-Key": self.key}, timeout=30, pin=getattr(self.fetch, "pin", ""), on_pin=self.on_pin)
        try:
            return c.send(method, f"/api/endpoints/{env}/docker/containers/{path}")
        finally:
            c.close()

    def _known(self, env, i):
        for e in (self.net or {}).get("envs", ()):
            for c in e["containers"] if type(env) is int and e["id"] == env else ():
                if c["id"] == i and re.fullmatch(r"[0-9a-f]{12}", i):
                    return c
        raise KeyError(i)

    def act(self, env, i, verb):
        c, what = self._known(env, i), VERBS[verb]
        if c["own"] and verb != "start":
            raise Refus("self")
        try:
            self._ask("POST", env, f"{i}/{what}")
        except HttpError as x:
            if x.status != 304:                 # 304 : déjà dans l'état demandé
                raise
        self._again()
        return c["name"]

    def logs(self, env, i, n=300):
        c = self._known(env, i)
        return {"name": c["name"], "lines": lines(self._ask("GET", env, f"{i}/logs?stdout=1&stderr=1&timestamps=1&tail={n}"))}

    def _again(self):
        try:
            self.poll()
        except Exception:                       # l'ordre est passé ; la prochaine lecture dira le reste
            pass

    def again(self):
        """Oublie ce que les registres ont répondu : tout sera redemandé."""
        self.remote = {}

    def _news(self, envs):
        """Dit pour chaque conteneur si son registre propose une image plus récente ; rien quand on ne peut pas savoir."""
        left, end = 0, time.monotonic() + BUDGET
        for v, rows in envs:
            if any((v["id"], r.get("ImageID")) not in self.local for r in rows):
                try:
                    had = {_s(x.get("Id")): {_s(d).rpartition("@")[2] for d in x.get("RepoDigests") or []} for x in self.fetch(f"/api/endpoints/{v['id']}/docker/images/json") if isinstance(x, dict)}
                except Exception:
                    continue
                self.local = {k: d for k, d in self.local.items() if k[0] != v["id"]} | {(v["id"], r.get("ImageID")): had.get(r.get("ImageID"), set()) for r in rows}
            for r, c in zip(rows, v["containers"]):
                name, mine = _s(r.get("Image")), self.local.get((v["id"], r.get("ImageID")))
                if not mine or "@" in name or name.startswith("sha256:"):
                    continue                    # construite sur place, ou figée exprès sur une empreinte
                k, now = (v["id"], name), time.monotonic()
                if now >= self.remote.get(k, ("", 0))[1]:
                    if now > end:
                        left += 1
                        continue
                    try:
                        got = _s(self.fetch(f"/api/endpoints/{v['id']}/docker/distribution/{quote(name, safe='/:')}/json")["Descriptor"]["digest"])
                    except Exception:
                        got = ""
                    self.remote = {**self.remote, k: (got, now + EVERY)}
                got = self.remote[k][0]
                c["new"] = got not in mine if got else None
        return left

    def _sys(self, env):
        """Système de la machine qui porte Docker ; il change rarement et ne manque à personne s'il est refusé."""
        got, end = self.sys.get(env, (None, 0))
        if time.monotonic() >= end:
            try:
                i = self.fetch(f"/api/endpoints/{env}/docker/info")
                num = lambda v: v if type(v) is int and v > 0 else None
                got = {"host": _s(i.get("Name"), 100), "os": _s(i.get("OperatingSystem"), 100), "kernel": _s(i.get("KernelVersion"), 100), "arch": _s(i.get("Architecture"), 30),
                       "cores": num(i.get("NCPU")), "maxmem": num(i.get("MemTotal")), "docker": _s(i.get("ServerVersion"), 40)}
            except Exception:
                pass
            self.sys[env] = (got, time.monotonic() + INFO)
        return got

    def poll(self):
        rows = self.fetch("/api/endpoints")
        if not isinstance(rows, list):
            raise Motif("parse")
        envs, raw = [], []
        for e in rows[:50]:
            if not isinstance(e, dict) or not isinstance(e.get("Id"), int):
                continue
            docker = e.get("Type") in DOCKER
            v = {"id": e["Id"], "name": _s(e.get("Name"), 100), "on": e.get("Status") == 1 or e.get("Type") in EDGE, "kind": "docker" if docker else "azure" if e.get("Type") == 3 else "kubernetes",
                 "error": "", "containers": [], "sys": None, "host": _host(e.get("PublicURL"), e.get("URL"), self.url)}
            if docker and v["on"]:
                try:
                    got = [(c, {**_box(c), "own": _own(c, self.me), "new": None}) for c in self.fetch(f"/api/endpoints/{e['Id']}/docker/containers/json?all=1")[:1000] if isinstance(c, dict)]
                    got.sort(key=lambda c: c[1]["name"].lower())
                    v["containers"] = [c for _, c in got]
                    raw.append((v, [c for c, _ in got]))
                    v["sys"] = self._sys(e["Id"])
                except Exception as x:
                    v["error"] = code(x)
            envs.append(v)
        try:
            s = self.fetch("/api/status")
        except HttpError:
            s = None
        left = self._news(raw) if self.updates else 0
        self.net = {"left": left, "updates": self.updates, "version": _s(s.get("Version"), 30) if isinstance(s, dict) else "", "envs": envs}
