"""Passerelle UniFi inventée qui accepte des écritures et s'en souvient. Sert à la démonstration et aux tests."""
import copy
import itertools
import json
import threading

NETS = [{"_id": "n1", "name": "Maison", "purpose": "corporate", "ip_subnet": "192.0.2.1/25", "vlan_enabled": False, "dhcpd_enabled": True, "dhcpd_start": "192.0.2.10", "dhcpd_stop": "192.0.2.99",
         "dhcpd_leasetime": 86400},
        {"_id": "n2", "name": "Objets", "purpose": "corporate", "ip_subnet": "192.0.2.129/26", "vlan_enabled": True, "vlan": 20, "dhcpd_enabled": True, "dhcpd_start": "192.0.2.140", "dhcpd_stop": "192.0.2.180",
         "dhcpd_leasetime": 86400},
        {"_id": "n9", "name": "Fibre", "purpose": "wan", "x_wan_password": "ne-doit-jamais-sortir"}]


class Gateway:
    """`handle(méthode, chemin, corps)` -> (état HTTP, réponse). `base(chemin)` répond aux lectures ordinaires."""
    def __init__(self, users=(), rules=(), devices=(), nets=NETS, base=None, official=True):
        self.lock, self.base, self.official = threading.RLock(), base, official
        self.ids = (f"{n:024x}" for n in itertools.count(0xa0))
        self.rest = {"user": [{"_id": next(self.ids), **u} for u in users], "portforward": [{"_id": next(self.ids), **r} for r in rules], "networkconf": copy.deepcopy(list(nets))}
        self.devices, self.blocked, self.writes, self.ignore = list(devices), set(), [], ()      # ignore : champs que cette passerelle oublie

    @staticmethod
    def ok(data=()):
        return 200, {"meta": {"rc": "ok"}, "data": copy.deepcopy(list(data))}

    @staticmethod
    def no(msg):
        return 400, {"meta": {"rc": "error", "msg": msg}, "data": []}

    def user(self, mac):
        return next((u for u in self.rest["user"] if u["mac"] == mac), None)

    def handle(self, method, path, body=None):
        body = json.loads(body) if isinstance(body, (bytes, str)) and body else body or {}
        path = path.split("?")[0].removeprefix("/proxy/network")
        with self.lock:
            if method != "GET":
                self.writes.append((method, path, body))
            if path.startswith("/integration/v1"):
                return self.v1(method, path[15:].strip("/").split("/"), body) if self.official else (404, {})
            p = path.strip("/").split("/")[3:]                  # /api/s/<site>/...
            if p[0] == "rest" and p[1] in self.rest:
                return self.table(method, p[1], p[2] if len(p) > 2 else "", body)
            if p == ["cmd", "stamgr"] and body.get("cmd") in ("block-sta", "unblock-sta"):
                (self.blocked.add if body["cmd"] == "block-sta" else self.blocked.discard)(body["mac"])
                u = self.user(body["mac"])
                if u:
                    u["blocked"] = body["mac"] in self.blocked
                return self.ok([u] if u else [])
            if p == ["cmd", "devmgr"] and body.get("cmd") == "power-cycle":
                return self.ok()
            if p == ["stat", "device"] and self.devices:
                return self.ok(self.devices)
            if method == "GET" and self.base:
                return 200, self.base(path)
            return self.ok() if method == "GET" else (404, {})

    def table(self, method, name, key, body):
        rows = self.rest[name]
        row = next((r for r in rows if r["_id"] == key), None)
        body = {k: v for k, v in body.items() if k not in self.ignore}
        if method == "GET":
            return self.ok([row] if row else [] if key else rows)
        if method == "POST":
            if name == "user" and self.user(body.get("mac")):
                return self.no("api.err.MacUsed")
            rows.append({"_id": next(self.ids), **body})
            return self.ok(rows[-1:])
        if not row:
            return self.no("api.err.IdInvalid")
        if method == "DELETE":
            rows.remove(row)
            return self.ok()
        row.update(body)
        return self.ok([row])

    def v1(self, method, p, body):
        page = lambda l: (200, {"offset": 0, "limit": 25, "count": len(l), "totalCount": len(l), "data": l})
        if p == ["sites"]:
            return page([{"id": "site-1", "internalReference": "default", "name": "Default"}])
        if p == ["sites", "site-1", "devices"]:
            return page([{"id": "dev-" + d["mac"], "macAddress": d["mac"]} for d in self.devices])
        if method == "POST" and p[-1] == "actions" and body == {"action": "POWER_CYCLE"}:
            return 200, {}
        return 404, {}
