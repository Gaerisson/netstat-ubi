"""Pannes : pages d'état officielles des services vus sur le réseau (format Statuspage, sans compte). Rien du réseau ne leur est envoyé."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from ..apps import APPS
from ..net import Client, code
from ..sources import Poller

PAGES = {     # application reconnue → hôte de sa page d'état ; hôtes vérifiés un par un
    "discord": "discordstatus.com", "cloudflare": "www.cloudflarestatus.com", "github": "www.githubstatus.com", "reddit": "www.redditstatus.com",
    "twitch": "status.twitch.com", "dropbox": "status.dropbox.com", "chatgpt": "status.openai.com", "claude": "status.claude.com",
    "epic": "status.epicgames.com", "vimeo": "www.vimeostatus.com", "ubiquiti": "status.ui.com", "npm": "status.npmjs.org",
    "tailscale": "status.tailscale.com", "zoom": "www.zoomstatus.com", "docker": "www.dockerstatus.com", "plex": "status.plex.tv",
    "proton": "status.proton.me", "ovh": "network.status-ovhcloud.com", "sonos": "status.sonos.com", "homeassistant": "status.nabucasa.com",
    "pypi": "status.python.org", "wikipedia": "www.wikimediastatus.net", "adguard": "status.adguard.com", "akamai": "www.akamaistatus.com",
    "mistral": "status.mistral.ai", "perplexity": "status.perplexity.com", "ring": "status.ring.com", "pinterest": "status.pinterest.com",
}
LEVEL = {"none": 0, "minor": 1, "major": 2, "critical": 3, "maintenance": 0}


def _since(s):
    try:
        return int(datetime.fromisoformat(s).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def summary(d):
    """Réponse de /api/v2/summary.json → état, texte, incidents en cours et parties touchées."""
    level = LEVEL[d["status"]["indicator"]]
    works = [m for m in d.get("scheduled_maintenances") or () if m.get("status") in ("in_progress", "verifying")]
    state = d["status"]["indicator"] if level else "maintenance" if works or d["status"]["indicator"] == "maintenance" else "ok"
    out = []
    for i in [*(d.get("incidents") or ()), *works][:10]:
        link = i.get("shortlink")
        out.append({"name": str(i.get("name") or "")[:200], "since": _since(i.get("started_at") or i.get("scheduled_for") or i.get("created_at")),
                    "link": link if isinstance(link, str) and link.startswith("https://") else "", "impact": str(i.get("impact") or "")[:20]})
    parts = [str(c.get("name"))[:80] for c in d.get("components") or () if not c.get("group") and c.get("status") not in ("operational", "under_maintenance", None)]
    return {"state": state, "level": level, "text": str(d["status"].get("description") or "")[:200], "incidents": out, "parts": parts[:8], "more": max(0, len(parts) - 8)}


def read(url):
    # « ca » : page publique, donc aucun certificat hors autorité reconnue
    c = Client(url, {"Accept": "application/json", "User-Agent": "NetStat-Ubi"}, timeout=10, cap=4 << 20, pin="ca")
    try:
        return json.loads(c.send("GET", "/api/v2/summary.json"))
    finally:
        c.close()


class Outages(Poller):
    """`seen()` → {application: nombre d'appareils} sur 24 h ; `apps` force ou écarte un service, `pages` en ajoute."""
    period = 300

    def __init__(self, apps, pages, seen, fetch=None, period=None):
        super().__init__(period)
        self.apps, self.pages, self.seen, self.fetch, self.net, self.lock = apps, pages, seen, fetch or read, None, threading.Lock()

    def wanted(self):
        seen, show = self.seen(), {k: v["show"] for k, v in self.apps.items()}
        out = [(k, APPS[k][0], "https://" + host, seen.get(k, 0)) for k, host in PAGES.items() if show.get(k) == "always" or k in seen and show.get(k) != "never"]
        return out + [("page:" + k, p["name"] or p["url"].split("//")[-1], p["url"], 0) for k, p in self.pages.items() if p["url"]]

    def _one(self, w):
        try:
            return summary(self.fetch(w[2])), None
        except Exception as x:
            return None, x

    def poll(self):
        want, old = self.wanted(), {r["id"]: r for r in (self.net or {}).get("rows", ())}
        if want:
            with ThreadPoolExecutor(8) as p:
                got = list(p.map(self._one, want))
        else:
            got = []
        rows = []
        for (k, name, url, n), (r, x) in zip(want, got):
            keep = r or {f: old[k][f] for f in ("state", "level", "text", "incidents", "parts", "more")} if r or k in old else \
                {"state": None, "level": 0, "text": "", "incidents": [], "parts": [], "more": 0}
            rows.append({"id": k, "name": name, "url": url, "devices": n, **keep, "err": code(x) if x else None})
        self.net = {"rows": sorted(rows, key=lambda r: (-r["level"], r["state"] != "maintenance", r["name"].lower()))}
        if got and all(x for _, x in got):
            raise got[0][1]
