"""FRP : tunnels publiés, vus depuis le tableau de bord du serveur (frps) ou du client (frpc). Lecture seule."""
import base64
from ..net import Client, HttpError, Motif
from ..sources import Poller

TYPES = ("tcp", "udp", "http", "https", "tcpmux", "stcp", "sudp", "xtcp")


def _n(v):
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else ""


def _get(o, *names):
    """Les anciennes versions écrivent remote_port, les nouvelles remotePort."""
    return next((o[k] for k in names if isinstance(o, dict) and o.get(k) is not None), None)


class Frp(Poller):
    period = 60

    def __init__(self, url, user, password, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.fetch, self.net = fetch or Client(url, {"Authorization": "Basic " + auth} if user else {}, pin=pin, on_pin=on_pin), None

    def poll(self):
        try:
            i = self.fetch("/api/serverinfo")
        except HttpError as x:
            if x.status != 404:
                raise
            self.net = self._client()
            return
        if not isinstance(i, dict) or "version" not in i:
            raise Motif("parse")
        self.net = self._server(i)

    def _server(self, i):
        home, out = _s(_get(i, "subdomainHost", "subdomain_host")), []
        for t in TYPES:
            try:
                r = self.fetch("/api/proxy/" + t)
            except HttpError as x:
                if x.status in (401, 403):
                    raise
                continue            # type inconnu de cette version
            for p in ((r.get("proxies") if isinstance(r, dict) else r) or [])[:500]:
                if not isinstance(p, dict):
                    continue
                c = p.get("conf")   # ce bloc peut porter des mots de passe : seuls ces champs en sortent
                names, sub = _get(c, "customDomains", "custom_domains"), _s(_get(c, "subdomain"))
                names = [_s(d) for d in names[:20] if _s(d)] if isinstance(names, list) else []
                out.append({"name": _s(p.get("name")), "type": t, "on": p.get("status") == "online", "port": _n(_get(c, "remotePort", "remote_port")),
                            "domains": names + ([f"{sub}.{home}" if home else sub] if sub else []), "conns": _n(_get(p, "curConns", "cur_conns")),
                            "rx": _n(_get(p, "todayTrafficIn", "today_traffic_in")), "tx": _n(_get(p, "todayTrafficOut", "today_traffic_out")),
                            "start": _s(_get(p, "lastStartTime", "last_start_time"), 20), "close": _s(_get(p, "lastCloseTime", "last_close_time"), 20)})
        return {"role": "server", "version": _s(i.get("version"), 30), "port": _n(_get(i, "bindPort", "bind_port")),
                "http": _n(_get(i, "vhostHTTPPort", "vhost_http_port")), "https": _n(_get(i, "vhostHTTPSPort", "vhost_https_port")),
                "tls": bool(i["tlsForce"]) if "tlsForce" in i else None, "clients": _n(_get(i, "clientCounts", "client_counts")),
                "conns": _n(_get(i, "curConns", "cur_conns")), "rx": _n(_get(i, "totalTrafficIn", "total_traffic_in")),
                "tx": _n(_get(i, "totalTrafficOut", "total_traffic_out")), "proxies": self._sort(out)}

    def _client(self):
        r = self.fetch("/api/status")
        if not isinstance(r, dict) or not all(isinstance(l, (list, type(None))) for l in r.values()):
            raise Motif("parse")
        return {"role": "client", "version": "", "proxies": self._sort(
            {"name": _s(p.get("name")), "type": _s(p.get("type"), 10) or t, "on": p.get("status") == "running", "error": _s(p.get("err")),
             "local": _s(p.get("local_addr")), "remote": _s(p.get("remote_addr"))} for t, l in r.items() for p in (l or [])[:500] if isinstance(p, dict))}

    @staticmethod
    def _sort(l):
        return sorted(l, key=lambda p: p["name"].lower())
