"""Listes publiques de destinations malveillantes : téléchargées, contrôlées, conservées, puis comparées ici même.
Rien du réseau n'est envoyé. Une liste illisible, tronquée ou brusquement réduite ne remplace jamais la précédente."""
import ipaddress
import json
import os
import time

from ..net import Client, Motif, code
from ..sources import Poller

DAY, STALE, KEEP, CAP = 86400, 7 * 86400, 30 * 86400, 100000
FILE = "intel.json"
PRIV = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                                          "192.168.0.0/16", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8")]
# Hébergeurs partagés : une adresse malveillante y côtoie des millions de fichiers ordinaires, leur nom ne prouve rien.
SHARED = ("github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "google.com", "googleusercontent.com", "googleapis.com",
          "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com", "discordapp.net", "onedrive.live.com", "1drv.ms", "sharepoint.com",
          "live.com", "windows.net", "azureedge.net", "microsoft.com", "amazonaws.com", "cloudfront.net", "cloudflare.com", "r2.dev", "workers.dev",
          "pages.dev", "mediafire.com", "mega.nz", "archive.org", "pastebin.com", "telegram.org", "t.me", "steamcommunity.com", "ipfs.io",
          "vercel.app", "netlify.app", "firebaseapp.com", "web.app", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "catbox.moe",
          "transfer.sh", "gofile.io", "backblazeb2.com", "digitaloceanspaces.com", "akamaized.net", "fastly.net", "jsdelivr.net", "apple.com", "icloud.com")


class Bad(Motif, ValueError):
    """Contenu refusé, avec un motif que l'interface sait dire."""


def _t(x, n=60):
    return str(x or "")[:n]


def _ip(x):
    try:
        a = ipaddress.ip_address(str(x))
    except ValueError:
        return ""
    return "" if any(a in n for n in PRIV if n.version == a.version) else a.compressed


def _shared(d):
    return any(d == s or d.endswith("." + s) for s in SHARED)


def _name(x):
    d = _t(x, 253).lower().strip().rstrip(".")
    return d if "." in d and not _shared(d) else ""


def feodo(raw):
    l = json.loads(raw)
    if not isinstance(l, list) or any(not isinstance(r, dict) or "ip_address" not in r for r in l):
        raise Bad("parse")
    return {i: ["ip", _t(r.get("malware")), _t(r.get("last_online") or r.get("first_seen"), 10)] for r in l if (i := _ip(r["ip_address"]))}


def drop(raw):
    rows = [json.loads(x) for x in raw.splitlines() if x.strip()]
    meta = rows.pop() if rows and isinstance(rows[-1], dict) and rows[-1].get("type") == "metadata" else None
    if not meta or not rows or meta.get("records") != len(rows):
        raise Bad("truncated")
    date, out = time.strftime("%Y-%m-%d", time.gmtime(float(meta.get("timestamp") or 0))), {}
    for r in rows:
        n = ipaddress.ip_network(r["cidr"], strict=False)
        if n.prefixlen >= (8 if n.version == 4 else 16) and not any(n.overlaps(p) for p in PRIV if p.version == n.version):
            out[n.compressed] = ["net", _t(r.get("sblid")), date]
    return out


def _reply(raw, key):
    """Réponse d'abuse.ch : « aucun résultat » est normal, tout autre refus est une erreur."""
    d = json.loads(raw)
    s = d.get("query_status") if isinstance(d, dict) else None
    if s in ("no_results", "no_result"):
        return []
    if s != "ok" or not isinstance(d.get(key), list):
        raise Bad("auth" if s in ("unknown_auth_key", "user_blacklisted") else "parse")
    return [r for r in d[key] if isinstance(r, dict)]


def urlhaus(raw):
    out = {}
    for r in _reply(raw, "urls"):
        h, end = _t(r.get("host"), 253), [_t(r.get("threat")), _t(r.get("date_added"), 10)]
        try:
            ipaddress.ip_address(h)
            h, kind = _ip(h), "ip"
        except ValueError:
            h, kind = _name(h), "host"
        if h:
            out[h] = [kind, *end]
    return out


def threatfox(raw):
    out = {}
    for r in _reply(raw, "data"):
        kind, x = r.get("ioc_type"), _t(r.get("ioc"), 253)
        try:
            if float(r.get("confidence_level") or 0) < 75:
                continue
        except (TypeError, ValueError):
            continue
        k = _name(x) if kind == "domain" else _ip(x.rpartition(":")[0].strip("[]")) if kind == "ip:port" else ""
        if k:
            out[k] = ["tree" if kind == "domain" else "ip", _t(r.get("malware_printable") or r.get("threat_type")), _t(r.get("last_seen") or r.get("first_seen"), 10)]
    return out


# nom -> (lecture, adresse, demande, cadence, clé nécessaire). Les listes à clé ne donnent que le récent : elles s'additionnent sur 30 jours.
LISTS = {
    "feodo": (feodo, "https://feodotracker.abuse.ch/downloads/ipblocklist.json", None, DAY, False),
    "drop4": (drop, "https://www.spamhaus.org/drop/drop_v4.json", None, DAY, False),
    "drop6": (drop, "https://www.spamhaus.org/drop/drop_v6.json", None, DAY, False),
    "urlhaus": (urlhaus, "https://urlhaus-api.abuse.ch/v1/urls/recent/", None, DAY // 4, True),
    "threatfox": (threatfox, "https://threatfox-api.abuse.ch/api/v1/", {"query": "get_iocs", "days": 7}, DAY // 4, True),
}


def download(name, key):
    _, url, body, _, _ = LISTS[name]
    root = "/".join(url.split("/", 3)[:3])
    c = Client(root, {"Accept": "application/json", "User-Agent": "NetStat-Ubi", **({"Auth-Key": key} if key else {})}, timeout=30, cap=16 << 20, pin="ca")
    try:
        return c.send("POST", url[len(root):], json.dumps(body), {"Content-Type": "application/json"}) if body else c.send("GET", url[len(root):])
    finally:
        c.close()


class Intel(Poller):
    period = 3600       # cadence de contrôle ; chaque liste a la sienne pour le téléchargement

    def __init__(self, key, data, fetch=None, clock=time.time, changed=None):
        super().__init__()
        self.key, self.path, self.fetch, self.clock, self.changed = key, os.path.join(data, FILE), fetch or download, clock, changed
        self.net, self.st = None, self._load()
        self._index()

    def on(self, name):
        return bool(self.key) or not LISTS[name][4]

    def _load(self):
        new = {k: {"rows": {}, "ok": 0, "tried": 0, "since": 0, "low": 0, "err": None} for k in LISTS}
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            for k, s in new.items():
                o = d.get(k) or {}
                if isinstance(o.get("rows"), dict) and all(isinstance(v, list) and len(v) >= 3 for v in o["rows"].values()):
                    s.update({x: o[x] for x in s if x in o})
                    if s["err"] == "auth":
                        s["tried"] = 0          # la clé a pu être corrigée depuis
        except (OSError, ValueError, AttributeError):
            pass                        # première fois, ou fichier abîmé : tout est redemandé
        return new

    def _save(self):
        with open(self.path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(self.st, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(self.path + ".tmp", self.path)

    def _index(self):
        ips, nets, hosts, tree = {}, {4: {}, 6: {}}, {}, {}
        for name, s in self.st.items():
            if not self.on(name):
                continue
            for k, (kind, why, date, *_) in s["rows"].items():
                info = (name, why, date)
                if kind == "net":
                    n = ipaddress.ip_network(k)
                    nets[n.version].setdefault(n.prefixlen, {})[int(n.network_address) >> (n.max_prefixlen - n.prefixlen)] = info
                else:
                    {"ip": ips, "host": hosts, "tree": tree}[kind].setdefault(k, info)
        self.ix = ips, nets, hosts, tree        # remplacé d'un bloc : une comparaison en cours garde l'ancien

    @staticmethod
    def _info(x):
        return x and dict(zip(("list", "why", "date"), x))

    def ip(self, addr):
        ips, nets, _, _ = self.ix
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return None
        if x := ips.get(a.compressed):
            return self._info(x)
        n = int(a)
        for size, d in nets[a.version].items():
            if x := d.get(n >> (a.max_prefixlen - size)):
                return self._info(x)
        return None

    def dom(self, name):
        _, _, hosts, tree = self.ix
        d = name.lower().rstrip(".")
        if x := hosts.get(d):
            return self._info(x)
        while "." in d:
            if x := tree.get(d):
                return self._info(x)
            d = d.split(".", 1)[1]
        return None

    def stale(self):
        """Listes allumées sans mise à jour réussie depuis plus de 7 jours."""
        now = self.clock()
        return [{"id": k, "ok": s["ok"] or None} for k, s in self.st.items() if self.on(k) and s["since"] and now - max(s["ok"], s["since"]) > STALE]

    def _take(self, name, s, now):
        parse, _, _, _, adds = LISTS[name]
        rows = parse(self.fetch(name, self.key if adds else ""))
        if adds:
            rows = {**{k: v for k, v in s["rows"].items() if now - v[3] <= KEEP}, **{k: [*v, int(now)] for k, v in rows.items()}}
            if len(rows) > CAP:
                rows = dict(sorted(rows.items(), key=lambda x: -x[1][3])[:CAP])
        elif len(s["rows"]) >= 50 and len(rows) * 2 < len(s["rows"]) and s["low"] < 2:
            s["low"] += 1
            raise Bad("reduced")
        fresh = bool(rows.keys() - s["rows"].keys())
        s.update(rows=rows, ok=now, low=0, err=None)
        return fresh

    def poll(self):
        now, fresh, asked, last = self.clock(), False, False, None
        for name, s in self.st.items():
            if not self.on(name):
                s["since"] = 0
                continue
            if not s["since"]:
                s["since"], asked = now, True
            if now - s["tried"] < (3600 if s["err"] == "unreachable" else LISTS[name][3]):
                continue
            s["tried"], asked = now, True
            try:
                fresh |= self._take(name, s, now)
            except Exception as x:      # une liste en panne n'empêche pas les autres
                s["err"], last = code(x), x
        if asked:
            self._index()
            self._save()
        old = {r["id"] for r in self.stale()}
        self.net = {"lists": [{"id": k, "n": len(s["rows"]) if self.on(k) else 0, "ok": s["ok"] or None, "err": s["err"] if self.on(k) else None,
                               "off": not self.on(k), "old": k in old} for k, s in self.st.items()]}
        if fresh and self.changed:
            self.changed()
        if not any(s["ok"] for k, s in self.st.items() if self.on(k)):
            raise last or Motif(next(s["err"] or "unreachable" for k, s in self.st.items() if self.on(k)))
