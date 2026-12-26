"""Nginx Proxy Manager et NPMplus : domaines publiés, destination, certificat. Seule la session est ouverte, rien n'est modifié."""
import json, ssl, time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from ..net import Client, HttpError, Motif
from ..sources import Poller
from .monitor import served

COOKIE = "__Host-Http-token"            # NPMplus rend sa session dans ce cookie, NPM dans le corps de la réponse
ZONE, QUARTER = 14 * 3600, 900         # un fuseau s'écarte d'UTC de quatorze heures au plus, par quarts d'heure
AGAIN, CLOSED = 600, 3600              # nouvel essai : certificat non reconnu, port HTTPS injoignable


def _when(v):
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())
    except ValueError:
        return None


class Npm(Poller):
    period = 60

    def __init__(self, url, user, password, fetch=None, period=None, pin="", on_pin=None, port=443):
        super().__init__(period)
        self.fetch = fetch or Client(url, {}, pin=pin, on_pin=on_pin)
        self.user, self.password, self.head, self.plus, self.net = user, password, None, False, None
        self.host, self.port, self.known, self.wait, self.closed = urlsplit(url).hostname, port, {}, {}, 0

    def _login(self):
        try:
            r = json.loads(self.fetch.send("POST", "/api/tokens", json.dumps({"identity": self.user, "secret": self.password}).encode(), {"Content-Type": "application/json"}))
        except HttpError as x:
            raise (Motif("auth") if x.status == 400 else x) from None
        c = self.fetch.cookies
        if r.get("token"):
            self.head, self.plus = {"Authorization": "Bearer " + r["token"]}, False
        elif c.get(COOKIE):
            self.head, self.plus = {"Cookie": f"{COOKIE}={c[COOKIE]}"}, True
        else:
            raise Motif("2fa" if r.get("requires_2fa") or any("challenge" in k for k in c) else "parse")

    def _check(self, rows):
        """NPM annonce la fin à l'heure locale, sans fuseau ni date de début : le certificat servi donne les deux."""
        now = time.time()
        for h in rows:
            c = h["cert"]
            if not (c and c["end"] and h["on"] and h["domains"]) or now < self.closed:
                continue
            i, said = c["id"], c["end"]
            if self.known.get(i, (None,))[0] == said or now < self.wait.get((i, said, h["id"]), 0):
                continue
            try:
                v = served(self.host, self.port, h["domains"][0].replace("*", "www"), 3)
            except (ssl.SSLError, ValueError):       # ce nom n'a pas de réponse HTTPS valable : les autres peuvent en avoir une
                v = None
            except OSError:
                self.closed = now + CLOSED
                break
            gap = v and said - v[1]
            if v and abs(gap) <= ZONE and gap % QUARTER == 0:      # sinon, c'est un autre certificat qui est servi
                self.known[i] = (said, int(gap), int(v[1] - v[0]))
            else:
                self.wait[i, said, h["id"]] = now + AGAIN
        self.wait = {k: t for k, t in self.wait.items() if t > now}
        for h in rows:
            c = h["cert"]
            if c and c["end"] and c["id"] in self.known:           # juste après un renouvellement, l'écart et la durée d'avant servent encore
                _, gap, life = self.known[c["id"]]
                c["end"] -= gap
                c["start"] = c["end"] - life

    def poll(self):
        fresh = not self.head
        if fresh:
            self._login()
        path = "/api/nginx/proxy-hosts?expand=certificate"
        try:
            rows = self.fetch.send("GET", path, None, self.head)
        except HttpError as x:
            if x.status not in (401, 403) or fresh:
                raise
            self.head = None
            self._login()
            rows = self.fetch.send("GET", path, None, self.head)
        out = []
        for h in json.loads(rows):
            m, c = h.get("meta") or {}, h.get("certificate") if h.get("certificate_id") else None
            out.append({"id": h["id"], "domains": [str(d)[:200] for d in h.get("domain_names") or ()][:50], "scheme": h.get("forward_scheme", ""), "host": str(h.get("forward_host", ""))[:200],
                        "port": h.get("forward_port"), "on": bool(h.get("enabled")), "ok": m.get("nginx_online"), "err": str(m.get("nginx_err") or "")[:200],
                        "ssl": bool(h.get("ssl_forced")), "access": bool(h.get("access_list_id")),
                        "cert": {"id": h["certificate_id"], "name": str(c.get("nice_name") or "")[:100], "by": str(c.get("provider") or "")[:40], "start": None, "end": _when(c.get("expires_on"))} if c else None})
        self._check(out)
        self.net = {"plus": self.plus, "hosts": out}
