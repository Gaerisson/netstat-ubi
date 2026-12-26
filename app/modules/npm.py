"""Nginx Proxy Manager et NPMplus : domaines publiés, destination, certificat. Seule la session est ouverte, rien n'est modifié."""
import json
from datetime import datetime, timezone
from ..net import Client, HttpError, Motif
from ..sources import Poller

COOKIE = "__Host-Http-token"            # NPMplus rend sa session dans ce cookie, NPM dans le corps de la réponse


def _when(v):
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())
    except ValueError:
        return None


class Npm(Poller):
    period = 60

    def __init__(self, url, user, password, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.fetch = fetch or Client(url, {}, pin=pin, on_pin=on_pin)
        self.user, self.password, self.head, self.plus, self.net = user, password, None, False, None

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
                        "cert": {"name": str(c.get("nice_name") or "")[:100], "by": str(c.get("provider") or "")[:40], "end": _when(c.get("expires_on"))} if c else None})
        self.net = {"plus": self.plus, "hosts": out}
