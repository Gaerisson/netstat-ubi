"""Proxmox VE : nœuds, machines, conteneurs, stockage et sauvegardes, avec un jeton en lecture seule (rôle PVEAuditor)."""
import re, time
from urllib.parse import quote
from ..net import Client, HttpError, Motif
from ..sources import Poller

DETAIL = 300                # secondes entre deux lectures des adresses et des sauvegardes
MAC = re.compile(r"(?:^|,)(?:hwaddr|virtio|e1000e?|vmxnet3|rtl8139|[a-z0-9-]+)=((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})")
IP = re.compile(r"(?:^|,)ip6?=([0-9A-Fa-f.:]+)/\d+")


class Proxmox(Poller):
    period = 15

    def __init__(self, url, token, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.fetch = fetch or Client(url, {"Authorization": "PVEAPIToken=" + token}, pin=pin, on_pin=on_pin)
        self.net, self.addr, self.next, self.extra = None, {}, 0, {"bare": None, "backups": None}

    def _get(self, path):
        return self.fetch("/api2/json" + path)["data"]

    def _try(self, path):
        """Lecture d'un détail : un refus ne doit pas cacher le reste."""
        try:
            return self._get(path)
        except HttpError:
            return None

    def _details(self, res):
        addr = {}
        for r in res:
            if r["type"] in ("qemu", "lxc") and not r.get("template"):
                c = self._try(f"/nodes/{quote(r['node'], safe='')}/{r['type']}/{int(r['vmid'])}/config") or {}
                nets = [v for k, v in c.items() if re.fullmatch(r"net\d+", k) and isinstance(v, str)]
                addr[r["vmid"]] = ([m.lower() for v in nets for m in MAC.findall(v)], [i for v in nets for i in IP.findall(v)])
        bare = self._try("/cluster/backup-info/not-backed-up")
        tasks = []
        for r in res:
            if r["type"] == "node" and r.get("status") == "online":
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
            "nodes": [{"id": r["node"], "name": r["node"], "on": r.get("status") == "online", **use(r)} for r in res if r["type"] == "node"],
            "guests": sorted(({"id": r["vmid"], "kind": r["type"], "name": r.get("name") or str(r["vmid"]), "node": r["node"], "on": r.get("status") == "running", **use(r),
                               "macs": self.addr.get(r["vmid"], ([], []))[0], "ips": self.addr.get(r["vmid"], ([], []))[1], "saved": None if bare is None else r["vmid"] not in bare}
                              for r in res if r.get("vmid") in ids), key=lambda g: g["id"]),
            "storage": sorted(store.values(), key=lambda s: (not s["node"], s["id"])), "backups": self.extra["backups"]}
