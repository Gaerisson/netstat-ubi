"""Proxmox VE : nœuds, machines, conteneurs, stockage et sauvegardes, avec un jeton en lecture seule (rôle PVEAuditor)."""
import re, time
from urllib.parse import quote
from ..net import Client, HttpError, Motif
from ..sources import Poller

DETAIL = 300                # secondes entre deux lectures des adresses et des sauvegardes
MAC = re.compile(r"(?:^|,)(?:hwaddr|virtio|e1000e?|vmxnet3|rtl8139|[a-z0-9-]+)=((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})")
IP = re.compile(r"(?:^|,)ip6?=([0-9A-Fa-f.:]+)/\d+")


OSES = {"l26": "Linux", "l24": "Linux", "win11": "Windows 11", "win10": "Windows 10", "win8": "Windows 8", "win7": "Windows 7", "solaris": "Solaris"}


def _os(c, agent):
    """Nom donné par l'agent installé dans la machine, sinon le type choisi à sa création."""
    r = agent.get("result") if isinstance(agent, dict) else None
    if isinstance(r, dict) and isinstance(r.get("pretty-name") or r.get("name"), str):
        return (r.get("pretty-name") or r["name"])[:100]
    t = c.get("ostype")
    return "" if not isinstance(t, str) or t in ("other", "unmanaged") else OSES.get(t, t.capitalize())[:40]


def _node(s):
    if not isinstance(s, dict):
        return None
    of = lambda k: s[k] if isinstance(s.get(k), dict) else {}
    v = str(s.get("pveversion") or "").split("/")
    try:
        load = float(s["loadavg"][0])
    except (KeyError, IndexError, TypeError, ValueError):
        load = None
    return {"os": ("Proxmox VE " + (v[1] if len(v) > 1 else "")).strip()[:60], "kernel": str(of("current-kernel").get("release") or "")[:60], "model": str(of("cpuinfo").get("model") or "")[:100], "load": load}


class Proxmox(Poller):
    period = 15

    def __init__(self, url, token, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.fetch = fetch or Client(url, {"Authorization": "PVEAPIToken=" + token}, pin=pin, on_pin=on_pin)
        self.net, self.addr, self.os, self.sys, self.next, self.extra = None, {}, {}, {}, 0, {"bare": None, "backups": None}

    def _get(self, path):
        return self.fetch("/api2/json" + path)["data"]

    def _try(self, path):
        """Lecture d'un détail : un refus ne doit pas cacher le reste."""
        try:
            return self._get(path)
        except HttpError:
            return None

    def _agent(self, r, c):
        """Système vu par l'agent invité, s'il tourne et si le jeton en a le droit."""
        if r["type"] != "qemu" or r.get("status") != "running" or not re.match(r"(enabled=)?1\b", str(c.get("agent") or "")):
            return None
        try:
            return self._get(f"/nodes/{quote(r['node'], safe='')}/qemu/{int(r['vmid'])}/agent/get-osinfo")
        except Exception:                   # agent muet : la machine reste affichée
            return None

    def _details(self, res):
        addr = {}
        for r in res:
            if r["type"] in ("qemu", "lxc") and not r.get("template"):
                c = self._try(f"/nodes/{quote(r['node'], safe='')}/{r['type']}/{int(r['vmid'])}/config") or {}
                nets = [v for k, v in c.items() if re.fullmatch(r"net\d+", k) and isinstance(v, str)]
                self.os[r["vmid"]] = _os(c, self._agent(r, c))
                addr[r["vmid"]] = ([m.lower() for v in nets for m in MAC.findall(v)], [i for v in nets for i in IP.findall(v)])
        bare = self._try("/cluster/backup-info/not-backed-up")
        tasks = []
        for r in res:
            if r["type"] == "node" and r.get("status") == "online":
                self.sys[r["node"]] = _node(self._try(f"/nodes/{quote(r['node'], safe='')}/status"))
                l = self._try(f"/nodes/{quote(r['node'], safe='')}/tasks?typefilter=vzdump&limit=20")
                if l is not None:
                    tasks.append([{"node": r["node"], "vmid": int(t["id"]) if str(t.get("id") or "").isdigit() else None, "t": t.get("starttime"), "end": t.get("endtime"),
                                   "ok": None if not t.get("endtime") else str(t.get("status", "")).startswith(("OK", "WARNINGS"))} for t in l])
        self.addr = addr
        self.extra = {"bare": None if bare is None else {int(b["vmid"]) for b in bare},
                      "backups": sorted((t for l in tasks for t in l), key=lambda t: -(t["t"] or 0))[:40] if tasks else None}

    def poll(self):
        res = self._get("/cluster/resources")
        if not res:
            raise Motif("rights")           # Proxmox cache sans erreur ce que le jeton n'a pas le droit de voir
        ids = {r["vmid"] for r in res if r["type"] in ("qemu", "lxc") and not r.get("template")}
        if time.monotonic() >= self.next or ids != set(self.addr):
            self._details(res)
            self.next = time.monotonic() + DETAIL
        use = lambda r: {k: r.get(k) or 0 for k in ("cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime")}
        store, bare = {}, self.extra["bare"]
        for r in res:
            if r["type"] == "storage":
                i = r["storage"] if r.get("shared") else f"{r['node']}/{r['storage']}"
                store.setdefault(i, {"id": i, "name": r["storage"], "node": "" if r.get("shared") else r["node"], "type": r.get("plugintype", ""), "on": r.get("status") == "available",
                                     "used": r.get("disk") or 0, "total": r.get("maxdisk") or 0})
        self.net = {
            "nodes": [{"id": r["node"], "name": r["node"], "on": r.get("status") == "online", "sys": self.sys.get(r["node"]), **use(r)} for r in res if r["type"] == "node"],
            "guests": sorted(({"id": r["vmid"], "kind": r["type"], "name": r.get("name") or str(r["vmid"]), "node": r["node"], "on": r.get("status") == "running", "os": self.os.get(r["vmid"], ""), **use(r),
                               "macs": self.addr.get(r["vmid"], ([], []))[0], "ips": self.addr.get(r["vmid"], ([], []))[1], "saved": None if bare is None else r["vmid"] not in bare}
                              for r in res if r.get("vmid") in ids), key=lambda g: g["id"]),
            "storage": sorted(store.values(), key=lambda s: (not s["node"], s["id"])), "backups": self.extra["backups"]}
