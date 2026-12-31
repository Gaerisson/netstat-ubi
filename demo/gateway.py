"""Passerelle UniFi inventée qui accepte des écritures et s'en souvient. Sert à la démonstration et aux tests."""
import copy
import itertools
import json
import threading
import uuid
from urllib.parse import parse_qs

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
        self.rest = {"user": [{"_id": next(self.ids), **u} for u in users], "portforward": [{"_id": str(uuid.UUID(next(self.ids).zfill(32))), **r} for r in rules], "networkconf": copy.deepcopy(list(nets)),
                     "firewallgroup": [{"_id": "g1", "name": "Amis", "group_type": "address-group", "group_members": ["203.0.113.7", "203.0.113.8"]}]}
        self.replies = set()                # couples de zones dont le retour passe déjà : l'option « autoriser le retour » y est refusée
        self.fixed = False                  # vrai : la passerelle refuse de toucher à ses règles intégrées
        self.zone_key = "zoneId"            # « firewallZoneId » sur les versions plus anciennes : l'autre nom est refusé
        self.me = {"name": "netstat", "is_super": False, "role": "admin"}       # compte de la clé ; None : la passerelle refuse de le dire
        self.settings = [{"_id": next(self.ids), "key": "rsyslogd", "enabled": False, "this_controller": True, "ip": "", "port": 514, "debug": False,
                          "contents": ["device", "client", "admin_activity"]},
                         {"_id": next(self.ids), "key": "ips", "honeypot_enabled": True, "honeypot": [{"ip_address": "192.0.2.90", "network_id": "n1", "version": "v4"}]},
                         {"_id": next(self.ids), "key": "mgmt", "x_ssh_password": "ne-doit-jamais-sortir"}]
        # Pare-feu par zones, tel que l'API officielle le présente
        self.zones = [{"id": "z-in", "name": "Internal", "networkIds": ["o1"]}, {"id": "z-out", "name": "External", "networkIds": []}, {"id": "z-iot", "name": "Objets", "networkIds": ["o2"]}]
        self.apps = [{"id": 1, "name": "YouTube"}, {"id": 2, "name": "Net-flix"}]
        sys = lambda n, a, b, act: {"id": f"sys-{a}-{b}", "name": n, "enabled": True, "loggingEnabled": False, "action": {"type": act}, "source": {"zoneId": a}, "destination": {"zoneId": b},
                                    "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "metadata": {"origin": "SYSTEM_DEFINED"}}
        self.system = [sys("Allow All Traffic", "z-in", "z-out", "ALLOW"), sys("Allow All Traffic", "z-in", "z-iot", "ALLOW"), sys("Allow All Traffic", "z-iot", "z-out", "ALLOW"),       # politiques par défaut, dernières de chaque liste
                       sys("Block All Traffic", "z-iot", "z-in", "BLOCK"), sys("Block All Traffic", "z-out", "z-in", "BLOCK"), sys("Block All Traffic", "z-out", "z-iot", "BLOCK")]
        self.matching = []                  # listes d'adresses réutilisables par les règles
        self.policies, self.order, self.routes = [], {}, []             # order : (zone source, zone de destination) -> identifiants, dans l'ordre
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
        path, _, query = path.partition("?")
        path, query = path.removeprefix("/proxy/network"), {k: v[0] for k, v in parse_qs(query).items()}
        with self.lock:
            if method != "GET":
                self.writes.append((method, path, body))
            if path.startswith("/integration/v1"):
                return self.v1(method, path[15:].strip("/").split("/"), body, query) if self.official else (404, {})
            if path.startswith("/v2/api/site/default/trafficroutes"):
                return self.v2(method, path.split("/")[6:], body)
            p = path.strip("/").split("/")[3:]                  # /api/s/<site>/...
            if p == ["self"]:
                return self.ok([self.me]) if self.me else (403, {})
            if p == ["get", "setting"]:
                return self.ok(self.settings)
            if p[:2] == ["rest", "setting"] and method == "PUT" and len(p) == 4:
                row = next((r for r in self.settings if r["key"] == p[2] and r["_id"] == p[3]), None)
                if not row:
                    return self.no("api.err.IdInvalid")
                row.update({k: v for k, v in body.items() if k not in self.ignore})
                return self.ok([row])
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

    def v2(self, method, p, body):
        if self.routes is None:
            return 404, {}
        if method == "GET":
            return 200, copy.deepcopy(self.routes)
        if method == "POST":
            self.routes.append({**body, "_id": next(self.ids)})
            return 200, self.routes[-1]
        row = next((r for r in self.routes if p and r["_id"] == p[0]), None)
        if not row or method != "PUT":
            return 404, {}
        row.update(body)
        return 200, row

    def firewall(self, method, p, body, query, page):
        if p == ["zones"]:
            return page(self.zones)
        if p == ["policies", "ordering"]:
            k = query.get("sourceFirewallZoneId"), query.get("destinationFirewallZoneId")
            if method == "PUT" and "order" not in self.ignore:
                self.order[k] = list(body["orderedFirewallPolicyIds"]["beforeSystemDefined"])
            return 200, {"orderedFirewallPolicyIds": {"beforeSystemDefined": list(self.order.get(k, [])), "afterSystemDefined": []}}
        say = lambda x: {k: {self.zone_key if i == "zoneId" else i: w for i, w in v.items()} if k in ("source", "destination") else v for k, v in x.items()}
        if p == ["policies"] and method == "GET":
            return page([say(x) for x in copy.deepcopy(self.policies + self.system)])
        if method in ("POST", "PUT"):
            if any(self.zone_key not in body.get(k, {}) for k in ("source", "destination")):
                return 400, {"statusCode": 400, "statusName": "BAD_REQUEST", "message": f"'source.{self.zone_key}' must not be null"}
            body = {k: {"zoneId" if i == self.zone_key else i: w for i, w in v.items()} if k in ("source", "destination") else v for k, v in body.items()}
        if method in ("POST", "PUT") and body.get("action", {}).get("allowReturnTraffic") and (body["source"]["zoneId"], body["destination"]["zoneId"]) in self.replies:
            return 400, {"statusCode": 400, "statusName": "BAD_REQUEST", "message": "Return traffic can't be allowed"}
        if p == ["policies"] and method == "POST":
            row = {**{k: v for k, v in body.items() if k not in self.ignore}, "id": str(uuid.uuid4()), "index": 1, "metadata": {"origin": "USER_DEFINED"}}
            self.policies.append(row)
            self.order.setdefault((body["source"]["zoneId"], body["destination"]["zoneId"]), []).append(row["id"])
            return 200, row
        row = next((r for r in self.policies + (self.system if method == "PATCH" else []) if p[0] == "policies" and len(p) == 2 and r["id"] == p[1]), None)
        if row in self.system and self.fixed:
            return 400, {"statusCode": 400, "statusName": "BAD_REQUEST", "message": "System defined policy can't be updated"}
        if not row:
            return 404, {}
        if method == "PATCH" and "patch" not in self.ignore:
            row["loggingEnabled"] = body["loggingEnabled"]
        if method == "PUT":
            row.update({k: v for k, v in body.items() if k not in self.ignore})
        if method == "DELETE":
            self.policies.remove(row)
            for l in self.order.values():
                l[:] = [i for i in l if i != row["id"]]
        return 200, row

    def lists(self, method, p, body, page):
        if not p and method == "GET":
            return page(copy.deepcopy(self.matching))
        if method in ("POST", "PUT") and not body.get("items"):
            return 400, {"statusCode": 400, "statusName": "BAD_REQUEST", "message": "'items' must not be empty"}
        if not p:
            self.matching.append({**copy.deepcopy(body), "id": str(uuid.uuid4())})
            return 200, self.matching[-1]
        row = next((l for l in self.matching if l["id"] == p[0]), None)
        if not row:
            return 404, {}
        if method == "PUT":
            row.update(copy.deepcopy(body))
        if method == "DELETE":
            if row["id"] in str(self.policies):
                return 400, {"statusCode": 400, "statusName": "BAD_REQUEST", "message": "Traffic matching list is in use"}
            self.matching.remove(row)
        return 200, copy.deepcopy(row)

    def v1(self, method, p, body, query):
        n, size = int(query.get("offset", 0)), int(query.get("limit", 25))
        page = lambda l: (200, {"offset": n, "limit": size, "count": len(l[n:n + size]), "totalCount": len(l), "data": l[n:n + size]})
        if p[:3] == ["sites", "site-1", "firewall"]:
            return self.firewall(method, p[3:], body, query, page)
        if p[:3] == ["sites", "site-1", "traffic-matching-lists"]:
            return self.lists(method, p[3:], body, page)
        if p == ["dpi", "applications"]:
            return page(self.apps)
        if p == ["sites", "site-1", "networks"]:
            return page([{"id": "o" + r["_id"][1:], "name": r["name"], "vlanId": r.get("vlan", 1)} for r in self.rest["networkconf"] if r["purpose"] != "wan"])
        if p == ["sites"]:
            return page([{"id": "site-1", "internalReference": "default", "name": "Default"}])
        if p == ["sites", "site-1", "devices"]:
            return page([{"id": "dev-" + d["mac"], "macAddress": d["mac"]} for d in self.devices])
        if method == "POST" and p[-1] == "actions" and body == {"action": "POWER_CYCLE"}:
            return 200, {}
        return 404, {}
