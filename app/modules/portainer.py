"""Portainer : conteneurs de chaque environnement, leur état et leurs ports. Lecture seule."""
import re
from urllib.parse import urlsplit
from ..net import Client, HttpError, Motif, code
from ..sources import Poller

DOCKER, EDGE = (1, 2, 4), (4, 7)


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else ""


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

    def __init__(self, url, key, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.url = url
        self.fetch, self.net = fetch or Client(url, {"X-API-Key": key}, pin=pin, on_pin=on_pin), None

    def poll(self):
        rows = self.fetch("/api/endpoints")
        if not isinstance(rows, list):
            raise Motif("parse")
        envs = []
        for e in rows[:50]:
            if not isinstance(e, dict) or not isinstance(e.get("Id"), int):
                continue
            docker = e.get("Type") in DOCKER
            v = {"id": e["Id"], "name": _s(e.get("Name"), 100), "on": e.get("Status") == 1 or e.get("Type") in EDGE, "kind": "docker" if docker else "azure" if e.get("Type") == 3 else "kubernetes",
                 "error": "", "containers": [], "host": _host(e.get("PublicURL"), e.get("URL"), self.url)}
            if docker and v["on"]:
                try:
                    v["containers"] = sorted((_box(c) for c in self.fetch(f"/api/endpoints/{e['Id']}/docker/containers/json?all=1")[:1000] if isinstance(c, dict)), key=lambda c: c["name"].lower())
                except Exception as x:
                    v["error"] = code(x)
            envs.append(v)
        try:
            s = self.fetch("/api/status")
        except HttpError:
            s = None
        self.net = {"version": _s(s.get("Version"), 30) if isinstance(s, dict) else "", "envs": envs}
