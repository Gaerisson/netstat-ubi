"""Nginx Proxy Manager et NPMplus : domaines publiés, destination, certificat. Seul un domaine peut être suspendu ou réactivé, sur demande."""
import json, socket, ssl, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit
from ..net import Client, HttpError, Motif, code
from ..sources import Poller
from .monitor import served

COOKIE = "__Host-Http-token"            # NPMplus rend sa session dans ce cookie, NPM dans le corps de la réponse
ZONE, QUARTER = 14 * 3600, 900         # un fuseau s'écarte d'UTC de quatorze heures au plus, par quarts d'heure
AGAIN, CLOSED = 600, 3600              # nouvel essai : certificat non reconnu, port HTTPS injoignable

MORE = {"redirects": "redirection-hosts", "streams": "streams", "dead": "dead-hosts", "lists": "access-lists", "certs": "certificates"}
HERE = ("localhost", "127.0.0.1", "::1")


def reach(host, port):
    """Temps, en millisecondes, pour ouvrir le port du service ; rien ne lui est envoyé."""
    t = time.monotonic()
    socket.create_connection((host, port), 2).close()
    return round((time.monotonic() - t) * 1000)


def _names(v):
    return [str(d)[:200] for d in v[:50]] if isinstance(v, list) else []


def _state(h):
    m = h.get("meta") if isinstance(h.get("meta"), dict) else {}
    return {"id": h["id"], "domains": _names(h.get("domain_names")), "on": bool(h.get("enabled")), "ok": m.get("nginx_online"), "err": str(m.get("nginx_err") or "")[:200]}


def _when(v):
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())
    except ValueError:
        return None


class Npm(Poller):
    period = 60

    def __init__(self, url, user, password, fetch=None, period=None, pin="", on_pin=None, port=443, probe=reach):
        super().__init__(period)
        self.fetch = fetch or Client(url, {}, pin=pin, on_pin=on_pin)
        self.user, self.password, self.head, self.plus, self.net = user, password, None, False, None
        self.host, self.port, self.known, self.wait, self.closed = urlsplit(url).hostname, port, {}, {}, 0
        self.probe = probe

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

    def act(self, kind, i, verb):
        """Suspend ou réactive un domaine, une redirection, un flux ou une page d'erreur déjà lus."""
        path, on = {**MORE, "hosts": "proxy-hosts"}[kind] if kind in ("hosts", "redirects", "streams", "dead") else "", {"stop": "disable", "start": "enable"}[verb]
        row = next((h for h in (self.net or {}).get(kind, ()) if path and h["id"] == i), None)
        if not row:
            raise KeyError(i)
        path = f"/api/nginx/{path}/{row['id']}/{on}"
        for again in (True, False):
            if not self.head:
                self._login()
                again = False
            try:
                self.fetch.send("POST", path, None, self.head)
                break
            except HttpError as x:
                if x.status not in (401, 403) or not again:
                    raise
                self.head = None
        try:
            self.poll()
        except Exception:                       # l'ordre est passé ; la prochaine lecture dira le reste
            pass
        return (row.get("domains") or [f":{row.get('port') or ''}"])[0]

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
            c = h.get("certificate") if h.get("certificate_id") else None
            out.append({**_state(h), "scheme": h.get("forward_scheme", ""), "host": str(h.get("forward_host", ""))[:200],
                        "port": h.get("forward_port"), "ssl": bool(h.get("ssl_forced")), "access": bool(h.get("access_list_id")), "list": h.get("access_list_id"),
                        "cert": {"id": h["certificate_id"], "name": str(c.get("nice_name") or "")[:100], "by": str(c.get("provider") or "")[:40], "start": None, "end": _when(c.get("expires_on"))} if c else None})
        self._check(out)
        more = self._more()
        lists, certs = {x["id"]: x for x in more["lists"]}, {x["id"]: x for x in more["certs"]}
        for h in out:                                              # le certificat servi a pu corriger la date annoncée
            if h["cert"] and h["cert"]["id"] in certs:
                certs[h["cert"]["id"]].update(start=h["cert"]["start"], end=h["cert"]["end"])
        for h in out + more["redirects"] + more["streams"] + more["dead"]:
            i = h["cert"]["id"] if isinstance(h.get("cert"), dict) else h.get("cert")
            if i in certs:
                certs[i]["used"] += 1
            if not isinstance(h.get("cert"), dict):
                h["cert"] = {k: certs[i][k] for k in ("id", "name", "by", "start", "end")} if i in certs else None
        for h in out:
            x = lists.get(h["list"])
            h["list"] = x and x["name"]
            if x:
                x["hosts"] += h["domains"][:1]
        self._reach(out + more["streams"])
        self.net = {"plus": self.plus, "hosts": out, **more}

    def _more(self):
        """Le reste de ce que NPM publie. Un compte restreint n'en voit qu'une partie ; seuls les champs utiles sont gardés, jamais les identifiants."""
        out, miss = {}, {}
        make = {"redirects": lambda h: {**_state(h), "to": f"{h['forward_scheme']}://{h['forward_domain_name']}" if h.get("forward_scheme") in ("http", "https") else str(h["forward_domain_name"])[:200],
                                        "code": h.get("forward_http_code"), "path": bool(h.get("preserve_path")), "ssl": bool(h.get("ssl_forced")), "cert": h.get("certificate_id")},
                "streams": lambda h: {**_state(h), "port": h["incoming_port"], "host": str(h["forwarding_host"])[:200], "to": h["forwarding_port"], "tcp": bool(h.get("tcp_forwarding")), "udp": bool(h.get("udp_forwarding")), "cert": h.get("certificate_id")},
                "dead": lambda h: {**_state(h), "cert": h.get("certificate_id")},
                "lists": lambda h: {"id": h["id"], "name": str(h.get("name") or "")[:100], "any": bool(h.get("satisfy_any")), "auth": bool(h.get("pass_auth")), "hosts": []},
                "certs": lambda h: {"id": h["id"], "name": str(h.get("nice_name") or "")[:100], "by": str(h.get("provider") or "")[:40], "domains": _names(h.get("domain_names")), "start": None, "end": _when(h.get("expires_on")), "used": 0}}
        for k, path in MORE.items():
            try:
                out[k] = [make[k](h) for h in json.loads(self.fetch.send("GET", "/api/nginx/" + path, None, self.head))[:1000]]
            except Exception as x:
                out[k], miss[k] = [], code(x)
        return {**out, "miss": miss}

    def _reach(self, rows):
        """Le service derrière chaque domaine répond-il ? Une machine « localhost » est celle de NPM."""
        def ask(at):
            try:
                return True, self.probe(*at)
            except (ConnectionError, TimeoutError):
                return False, None
            except Exception:                                       # nom propre à Docker, réseau hors de portée : on ne peut rien en dire
                return None, None
        for h in rows:
            h["at"] = self.host if h["host"] in HERE else h["host"]
            h["key"] = (h["at"], h.get("to") or h.get("port")) if h["on"] and h.get("tcp", True) else None
        keys = list({h["key"] for h in rows if h["key"]})[:300]
        with ThreadPoolExecutor(16) as pool:
            got = dict(zip(keys, pool.map(ask, keys)))
        for h in rows:
            h["up"], h["ms"] = got.get(h.pop("key"), (None, None))
