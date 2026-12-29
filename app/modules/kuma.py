"""Uptime Kuma : états lus sur /metrics avec une clé API (version 1.21 ou plus récente) ; groupes, barres et disponibilité lus sur une page de statut publiée. Lecture seule."""
import base64, json, math, re, time
from datetime import datetime, timezone
from ..net import Client, HttpError, Motif, code
from ..sources import Poller

LINE = re.compile(r'([A-Za-z_:][\w:]*)(?:\{((?:[^"}]|"(?:[^"\\]|\\.)*")*)\})?\s+(\S+)')
LABEL = re.compile(r'([A-Za-z_]\w*)="((?:[^"\\]|\\.)*)"')
STATE = {0: "down", 1: "up", 2: "pending", 3: "pause"}


def metrics(text):
    """Lignes « nom{étiquettes} valeur » du format Prometheus ; tout ce qui n'y ressemble pas est ignoré."""
    out = []
    for line in text.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        try:
            v = float(m[3])
        except ValueError:
            continue
        if math.isfinite(v):
            out.append((m[1], {k: re.sub(r"\\(.)", lambda e: "\n" if e[1] == "n" else e[1], x) for k, x in LABEL.findall(m[2] or "")}, v))
    return out


def _target(l):
    host, port = (l.get(k, "") if l.get(k) not in ("null", "undefined") else "" for k in ("monitor_hostname", "monitor_port"))
    url = l.get("monitor_url", "")
    return url if url not in ("", "null", "https://", "http://") else host + (":" + port if host and port else "")


_num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
_str = lambda v, n: v[:n] if isinstance(v, str) else ""


def _beat(b):
    """[état, ms, heure] d'un battement ; les heures d'Uptime Kuma sont en temps universel."""
    try:
        t = datetime.fromisoformat(b["time"])
        s = STATE[b["status"]] and b["status"]
        return [s, round(b["ping"]) if _num(b.get("ping")) else None, int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())]
    except (KeyError, TypeError, ValueError):
        return None


def status_page(slug, page, beats):
    """Page de statut et battements, tels que le site les affiche."""
    conf, groups = page["config"], page["publicGroupList"]
    marks, ratio = beats["heartbeatList"], beats.get("uptimeList")
    if not isinstance(conf, dict) or not isinstance(groups, list) or not isinstance(marks, dict):
        raise Motif("parse")
    ratio = ratio if isinstance(ratio, dict) else {}

    def row(m):
        i = str(m.get("id"))
        l, up = marks.get(i), ratio.get(i + "_24")
        l = [x for x in map(_beat, l if isinstance(l, list) else ()) if x][-100:]
        return {"id": i, "name": _str(m.get("name"), 100) or i, "type": _str(m.get("type"), 20), "state": STATE[l[-1][0]] if l else "wait", "ms": l[-1][1] if l else None,
                "up24": round(up * 100, 3) if _num(up) else None, "beats": l}
    out = [{"name": _str(g.get("name"), 100), "monitors": [row(m) for m in (g.get("monitorList") or ())[:300] if isinstance(m, dict)]} for g in groups[:100] if isinstance(g, dict)]
    news = page.get("incidents") or [page.get("incident")]          # une seule annonce avant la version 2.1, une liste ensuite
    news = [{"title": _str(n.get("title"), 200), "text": _str(n.get("content"), 1000), "tone": _str(n.get("style"), 20)} for n in (news if isinstance(news, list) else ())[:10] if isinstance(n, dict)]
    return {"slug": slug, "title": _str(conf.get("title"), 100) or slug, "error": None, "groups": out, "incidents": news}


class Kuma(Poller):
    period = 20

    def __init__(self, url, key, fetch=None, period=None, pin="", on_pin=None, page=""):
        super().__init__(period)
        self.fetch = fetch or Client(url, {"Authorization": "Basic " + base64.b64encode((":" + key).encode()).decode()} if key else {}, pin=pin, on_pin=on_pin)
        self.net, self.key, self.slug, self.page, self.next = None, key, page, None, 0

    def _page(self):
        """Uptime Kuma garde ces réponses une minute : inutile de les redemander avant."""
        if time.monotonic() < self.next:
            return self.page
        read = lambda p: json.loads(self.fetch.send("GET", "/api/status-page/" + p))
        try:
            self.page = status_page(self.slug, read(self.slug), read("heartbeat/" + self.slug))
        except Exception as x:
            e = "nopage" if isinstance(x, HttpError) and x.status == 404 else code(x)
            if not self.key:
                raise Motif(e) from None
            self.page = {"slug": self.slug, "title": "", "groups": [], "incidents": [], **(self.page or {}), "error": e}
        self.next = time.monotonic() + 60
        return self.page

    def poll(self):
        page = self._page() if self.slug else None
        rows = self._states() if self.key or not page else [{**{k: m[k] for k in ("id", "name", "type", "state", "ms")}, "target": "", "up": {"1d": m["up24"]} if m["up24"] is not None else {}, "cert": None}
                                                            for m in {m["id"]: m for g in page["groups"] for m in g["monitors"]}.values()]
        self.net = {"monitors": rows[:1000], **({"page": page} if page else {})}

    def _states(self):
        text = self.fetch.send("GET", "/metrics").decode("utf-8", "replace")
        rows = metrics(text)
        if not rows:
            raise Motif("parse")
        out = {}
        for name, l, v in rows:
            if not name.startswith("monitor_"):
                continue
            i = l.get("monitor_id") or l.get("monitor_name")
            if not i:
                continue
            if name == "monitor_status":
                out[i] = {"id": i, "name": l.get("monitor_name", i)[:100], "type": l.get("monitor_type", "")[:20], "target": _target(l)[:300], "state": STATE.get(int(v), "unknown"),
                          "ms": None, "up": {}, "cert": None}
            elif i not in out:
                continue
            elif name == "monitor_response_time":
                out[i]["ms"] = round(v) if v >= 0 else None
            elif name == "monitor_uptime_ratio":
                out[i]["up"][l.get("window", "")[:6]] = round(v * 100, 3)
            elif name == "monitor_cert_days_remaining":
                out[i]["cert"] = int(v)
        return list(out.values())
