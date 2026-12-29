"""Accès à la passerelle UniFi pour les actions : lecture, écriture, et ce qu'il faut pour lire ses réponses."""
import ipaddress
import json
import re

from .net import SAID, HttpError

MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


class Refus(Exception):
    """Action refusée : un motif connu de la page, et le champ en cause s'il y en a un."""
    def __init__(self, motif, champ="", by=""):
        super().__init__(motif)
        self.motif, self.champ, self.by = motif, champ, by


def zoned(p, key="zoneId"):
    """Règle de pare-feu dont la zone porte ce nom de champ : « zoneId » ici, « firewallZoneId » sur les passerelles plus anciennes."""
    side = lambda v: {key if k in ("zoneId", "firewallZoneId") else k: x for k, x in v.items()}
    return {k: side(v) if k in ("source", "destination") and isinstance(v, dict) else v for k, v in p.items()}


class Gate:
    """Lecture et écriture avec la clé d'écriture. Une réponse d'une forme inconnue arrête l'action."""
    def __init__(self, client, site="default"):
        self.client, self.site, self.uid, self.key = client, site, "", ""       # key : nom du champ de zone sur cette passerelle

    def _json(self, method, path, body=None):
        return json.loads(self.client.send(method, path, None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json"} if body is not None else None) or b"{}")

    def _call(self, method, path, body=None):
        d = self._json(method, path, body)
        if not isinstance(d, dict):
            raise Refus("unexpected")
        return d

    def _own(self, method, path, body=None):
        d = self._call(method, f"/api/s/{self.site}/{path}", body)
        if isinstance(d.get("meta"), dict) and d["meta"].get("rc") == "error" and d["meta"].get("msg") in SAID:
            raise HttpError(400, d["meta"]["msg"])
        if not isinstance(d.get("meta"), dict) or d["meta"].get("rc") != "ok" or not isinstance(d.get("data"), list) or not all(isinstance(x, dict) for x in d["data"]):
            raise Refus("unexpected")
        return d["data"]

    def read(self, what):
        return self._own("GET", what)

    def rights(self):
        """Le compte de cette clé peut-il écrire ? Seule une réponse connue vaut un oui ou un non."""
        me = next(iter(self.read("self")), {})
        return "yes" if me.get("is_super") is True or me.get("role") == "admin" else "no" if me.get("role") == "readonly" else "unknown"

    def write(self, method, path, body=None):
        return self._own(method, path, body)

    def v2(self, method, path, body=None):
        return self._json(method, f"/v2/api/site/{self.site}/{path}", body)

    def official(self, method, path, body=None):
        """API officielle, dont les sites portent un autre identifiant que celui de l'API interne."""
        if not self.uid:
            self.uid = next((x["id"] for x in self.items("sites", "") if x.get("internalReference") == self.site), "")
        if not self.uid:
            raise Refus("nosite")
        if method in ("POST", "PUT") and path.split("?")[0] != "firewall/policies/ordering" and path.startswith("firewall/policies"):
            if not self.key:
                self.items("firewall/policies")
            body = zoned(body, self.key or "zoneId")
        return self._call(method, f"/integration/v1/sites/{self.uid}/{path}", body)

    def items(self, path, base=None):
        """Liste entière, demandée page par page. `base` vide : liste commune à tous les sites."""
        l = []
        for _ in range(100):
            p = f"{path}?offset={len(l)}&limit=200"
            d = self.official("GET", p) if base is None else self._call("GET", "/integration/v1/" + p)
            if not isinstance(d.get("data"), list) or not all(isinstance(x, dict) for x in d["data"]):
                raise Refus("unexpected")
            l += d["data"]
            if not d["data"] or len(l) >= (d.get("totalCount") or 0):
                break
        else:
            raise Refus("unexpected")
        if path == "firewall/policies":         # ses règles d'origine disent quel nom elle emploie
            self.key = next((k for p in l for k in ("zoneId", "firewallZoneId") if isinstance(p.get("source"), dict) and k in p["source"]), "")
            l = [zoned(p) for p in l]
        return l

    def cycle(self, mac, port):
        """Coupe puis remet l'alimentation d'un port : API officielle, sinon commande interne."""
        try:
            pick = lambda path, ok: next((x["id"] for x in self._call("GET", "/integration/v1/" + path).get("data", []) if ok(x)), None)
            site = pick("sites?limit=200", lambda x: x.get("internalReference") == self.site)
            dev = site and pick(f"sites/{site}/devices?limit=200", lambda x: str(x.get("macAddress")).lower() == mac)
        except HttpError as x:
            if x.status != 404:
                raise
            dev = None
        if dev:
            self.client.send("POST", f"/integration/v1/sites/{site}/devices/{dev}/interfaces/ports/{port}/actions", b'{"action": "POWER_CYCLE"}', {"Content-Type": "application/json"})
        else:
            self.write("POST", "cmd/devmgr", {"cmd": "power-cycle", "mac": mac, "port_idx": port})


def _ip(x):
    try:
        return ipaddress.IPv4Address(x)
    except ValueError:
        return None


def _net(x):
    try:
        return ipaddress.IPv4Interface(x)
    except ValueError:
        return None


def ports(s):
    """« 80 », « 20-25 » ou « 80,443 » -> [(80, 80), …] ; None si ce n'est pas lisible."""
    l = []
    for p in str(s).split(","):
        m = re.fullmatch(r"\s*(\d{1,5})\s*(?:[-:]\s*(\d{1,5})\s*)?", p)
        if not m:
            return None
        a, b = int(m[1]), int(m[2] or m[1])
        if not 0 < a <= b < 65536:
            return None
        l.append((a, b))
    return l


def networks(raw):
    """Réseaux locaux. Seuls les champs utiles sont pris : ces fiches peuvent contenir des secrets."""
    l = []
    for n in raw:
        i = _net(n.get("ip_subnet"))
        if i and n.get("purpose") in ("corporate", "guest"):
            l.append({"id": n.get("_id"), "name": n.get("name") or "", "net": i.network, "gw": i.ip, "vlan": n.get("vlan") if n.get("vlan_enabled") else None, "on": bool(n.get("dhcpd_enabled")),
                      "start": _ip(n.get("dhcpd_start")), "stop": _ip(n.get("dhcpd_stop")), "lease": n.get("dhcpd_leasetime")})
    return l
