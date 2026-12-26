"""Uptime Kuma : états lus sur /metrics avec une clé API (version 1.21 ou plus récente). Lecture seule."""
import base64, math, re
from ..net import Client, Motif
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


class Kuma(Poller):
    period = 20

    def __init__(self, url, key, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.fetch = fetch or Client(url, {"Authorization": "Basic " + base64.b64encode((":" + key).encode()).decode()}, pin=pin, on_pin=on_pin)
        self.net = None

    def poll(self):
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
        self.net = {"monitors": list(out.values())[:1000]}
