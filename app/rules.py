"""Règles de pare-feu et routes VPN demandées depuis un tableau.

Les règles passent par l'API officielle de la passerelle, nouvelle règle en premier ; les routes VPN par son API
interne, absente de certaines versions. NetStat ne retouche que ce qu'il a créé, reconnu à son nom.
"""
import ipaddress
import re
import secrets
import time

from .gate import MAC, Refus, _ip, _net, networks, ports, zoned
from .net import HttpError

MARK = "NetStat "
PROTO = {"tcp": "TCP", "udp": "UDP"}
SCOPE = ("action", "source", "destination", "ipProtocolScope", "connectionStateFilter")
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")
plain = lambda s: re.sub(r"[^a-z0-9]", "", str(s).lower())


def within(want, got):
    """Tout ce qui est demandé se retrouve-t-il dans la réponse ? La passerelle peut ajouter des champs et changer l'ordre."""
    if isinstance(want, dict):
        return isinstance(got, dict) and all(within(v, got.get(k)) for k, v in want.items())
    if isinstance(want, list):
        return isinstance(got, list) and len(want) == len(got) and all(any(within(v, x) for x in got) for v in want)
    return want.lower() == got.lower() if isinstance(want, str) and isinstance(got, str) else want == got


def alike(a, b):
    a, b = ({k: x[k] for k in SCOPE if x.get(k)} for x in (a, b))
    return within(a, b) and within(b, a)


def _ports(l):
    return {"type": "PORTS", "matchOpposite": False, "items": [{"type": "PORT_NUMBER", "value": a} if a == b else {"type": "PORT_NUMBER_RANGE", "start": a, "stop": b} for a, b in l]}


def _addr(n):
    one = n.prefixlen == 32
    return {"type": "IP_ADDRESS", "ipAddressFilter": {"type": "IP_ADDRESSES", "matchOpposite": False, "items": [{"type": "IP_ADDRESS" if one else "SUBNET", "value": str(n.network_address if one else n)}]}}


def _replies(p, a, b):
    """Cette règle montre-t-elle que les réponses de b vers a passent : elle les autorise toutes, ou porte déjà a → b sans autoriser le retour ?"""
    act, pair, seen = p.get("action") or {}, tuple((p.get(k) or {}).get("zoneId") for k in ("source", "destination")), p.get("connectionStateFilter")
    ip = p.get("ipProtocolScope") or {}
    if (not p.get("enabled") or act.get("type") != "ALLOW" or (p.get("schedule") or {}).get("mode", "ALWAYS") != "ALWAYS" or p.get("ipsecFilter") or any((p.get(k) or {}).get("trafficFilter") for k in ("source", "destination"))
            or ip.get("protocolFilter") or ip.get("ipVersion", "IPV4_AND_IPV6") != "IPV4_AND_IPV6"):
        return False
    return pair == (b, a) and (not seen or "ESTABLISHED" in seen) or pair == (a, b) and act.get("allowReturnTraffic") is False and (not seen or "NEW" in seen)


class Rules:
    """À mêler à Actions : `gate`, `vital`, `clock`, `geo`, `expires` et le journal viennent de là."""
    apps = 0., {}

    # règles

    @staticmethod
    def _zones(g):
        try:
            zones, nets = g.items("firewall/zones"), g.items("networks")
        except HttpError as x:
            if x.status in (400, 404):
                raise Refus("nozones") from None
            raise
        by = {str(z.get("name")).lower(): z for z in zones}
        if not by.get("internal") or not by.get("external"):
            raise Refus("nozones")

        def of(n):
            l = [o for o in nets if o.get("name") == n["name"]]
            l = [o for o in l if (o.get("vlanId") or 1) == (n["vlan"] or 1)] if len(l) > 1 else l
            z = next((z for z in zones if len(l) == 1 and l[0].get("id") in (z.get("networkIds") or [])), None)
            if not z:
                raise Refus("nozones")
            return z
        return by, of, zones

    def _app(self, g, name):
        now = time.monotonic()
        if self.apps[0] < now:
            self.apps = now + 86400, {plain(a.get("name")): a.get("id") for a in g.items("dpi/applications", "")}
        i = self.apps[1].get(plain(name))
        if type(i) is not int:
            raise Refus("noapp", "value")
        return i

    def _filtered(self, g, cc, way):
        """La restriction par pays de la passerelle passe avant les règles : une autorisation n'y changerait rien."""
        s = self._geo(g)
        if not s:
            return [["country-unknown", ""]]
        return [["country-blocked", cc]] if s["on"] and cc and s[way] and (cc in s["countries"]) != s["allow"] else []

    @staticmethod
    def _geo(g):
        """Restriction par pays : réglage « usg_geo » des versions récentes, sinon champs « geo_ip_filtering_* » d'avant. None si aucun des deux."""
        l = g.read("get/setting")
        new = next((s for s in l if s.get("key") == "usg_geo"), None)
        if new:
            f = new.get("ip_filtering") or {}
            on, act, names, side = f.get("enabled", new.get("enabled", True)) and bool(f), f.get("action"), f.get("countries"), f.get("traffic_direction")
        else:
            s = next((s for s in l if "geo_ip_filtering_enabled" in s), None)
            if not s:
                return None
            on, act, names, side = (s.get("geo_ip_filtering_" + k) for k in ("enabled", "block", "countries", "traffic_direction"))
        return {"on": bool(on), "allow": act == "allow", "in": side not in ("egress", "outbound"), "out": side not in ("ingress", "inbound"),
                "countries": sorted({str(x).strip().upper() for x in (names if isinstance(names, list) else str(names or "").split(","))} - {""})}

    def region(self):
        """Restriction par pays de la passerelle, pour l'expliquer ; lecture seule, donc possible sans activer les actions."""
        s = self._geo(self.gate(force=True))
        if not s:
            raise Refus("nogeo")
        return s

    def _rule_add(self, g, a, who, kind):
        s = lambda k: a[k].strip() if isinstance(a.get(k), str) else ""
        act, way, what, value, dev, proto, mins = s("action"), s("way"), s("what"), s("value"), s("device"), s("proto"), a.get("minutes") or 0
        if act not in ("block", "allow") or what not in ("ip", "country", "domain", "app", "port"):
            raise Refus("kind")
        if way not in ("in", "out") or way == "in" and what in ("domain", "app"):
            raise Refus("way", "way")
        if proto not in ("", "tcp", "udp", "tcp_udp"):
            raise Refus("proto", "proto")
        if type(mins) is not int or not 0 <= mins <= 43200:
            raise Refus("minutes", "minutes")
        if act == "allow" and way == "in" and not dev:
            raise Refus("device", "device")                 # jamais tout le réseau ouvert à Internet
        port = value if what == "port" else s("port")
        l = ports(port) if port or what == "port" else []
        if l is None:
            raise Refus("port", "value" if what == "port" else "port")
        nets, home, about, mac = networks(g.read("rest/networkconf")), None, {"name": "", "ip": ""}, ""
        if dev:
            ip = _ip(dev)
            home = next((n for n in nets if ip and ip in n["net"]), None)
            if not home:
                raise Refus("net", "device")
            if ip == home["gw"]:
                raise Refus("gateway", "device")
            sta = next((c for c in g.read("stat/sta") if c.get("ip") == dev), None)
            users = g.read("rest/user")
            u = next((u for u in users if sta and u.get("mac") == sta.get("mac")), None) or next((u for u in users if not sta and u.get("use_fixedip") and u.get("fixed_ip") == dev), None)
            mac = str((sta or u or {}).get("mac") or "").lower()
            mac = mac if MAC.fullmatch(mac) else ""
            about = {"name": (u or {}).get("name") or (sta or {}).get("name") or (sta or {}).get("hostname") or "", "ip": dev}
        by, of, zones = self._zones(g)
        near, far, there, local = of(home) if home else by["internal"], by["external"], {}, False
        if what == "ip":
            n = _net(value)
            if not n or n.network.prefixlen < 8 or n.ip.is_multicast or n.ip.is_loopback or n.ip.is_unspecified or n.ip.is_link_local:
                raise Refus("ip", "value")
            value = str(n.network if n.network.prefixlen < 32 else n.ip)
            to = next((x for x in nets if n.network.overlaps(x["net"])), None)
            if to:
                if way == "in":
                    raise Refus("ip", "value")
                if n.ip == to["gw"]:
                    raise Refus("gateway", "value")
                if to is home or not home:
                    raise Refus("samenet", "value")         # ces échanges ne passent pas par la passerelle
                far, local = of(to), True
            there = _addr(n.network)
        elif what == "country":
            value = value.upper()
            if not re.fullmatch("[A-Z]{2}", value):
                raise Refus("country", "value")
            there = {"type": "REGION", "regionFilter": {"regions": [value]}}
        elif what == "domain":
            value = value.lower().rstrip(".")
            if not DOMAIN.fullmatch(value):
                raise Refus("domain", "value")
            there = {"type": "DOMAIN", "domainFilter": {"type": "DOMAINS", "domains": [value]}}
        elif what == "app":
            there = {"type": "APPLICATION", "applicationFilter": {"applicationIds": [self._app(g, value)]}}
        here = _addr(ipaddress.IPv4Network(dev)) if dev else {}
        if way == "out":
            here = {"type": "MAC_ADDRESS", "macAddressFilter": {"macAddresses": [mac]}} if mac else here
            src, dst = (near, here), (far, there)
        else:
            src, dst = (far, there), (near, here)
        if l:
            dst = dst[0], {"type": "PORT", **dst[1], "portFilter": _ports(l)}
        side = lambda x: {"zoneId": x[0]["id"], **({"trafficFilter": x[1]} if x[1] else {})}
        v4 = what == "ip" or way == "in" and (act == "allow" or dev)
        scope = {"ipVersion": "IPV4" if v4 else "IPV4_AND_IPV6"}
        if proto in PROTO:
            scope["protocolFilter"] = {"type": "NAMED_PROTOCOL", "protocol": {"name": PROTO[proto]}, "matchOpposite": False}
        elif l or proto:
            scope["protocolFilter"] = {"type": "PRESET", "preset": {"name": "TCP_UDP"}}
        body = {"enabled": True, "name": f"{MARK}{act} {value}"[:60] + " #" + secrets.token_hex(4), "description": "NetStat Ubi", "loggingEnabled": True,
                "action": {"type": "ALLOW", "allowReturnTraffic": True} if act == "allow" else {"type": "BLOCK"}, "source": side(src), "destination": side(dst), "ipProtocolScope": scope}
        if act == "block" and way == "in":
            body["connectionStateFilter"] = ["NEW", "INVALID"]          # les réponses aux demandes parties d'ici passent encore
        if any(p.get("enabled") and not p.get("schedule") and alike(p, body) for p in g.items("firewall/policies")):
            raise Refus("same")
        show = {"action": act, "way": way, "what": what, "value": value, "port": port if what != "port" else "", "proto": proto}
        warn, strong = self._stakes(show, about, who)
        if not dev:
            other = [str(z.get("name")) for z in zones if z.get("networkIds") and z is not near]
            warn += [["onezone", ", ".join(other)]] if other else []
        if act == "allow" and not local and what in ("ip", "country"):
            warn += self._filtered(g, value if what == "country" else self.geo(value) if "/" not in value else "", way)
        return {"about": about, "before": {}, "after": {**show, "minutes": mins}, "warn": warn, "strong": strong, **self._post(g, body, show, about, self.clock() + mins * 60 if mins else 0)}

    def _stakes(self, show, about, who):
        """Ce qu'il faut savoir avant de valider, et ce qu'il faut retaper si l'enjeu est réel."""
        ip, vital, warn = about["ip"], self.vital(), []
        if show["action"] == "allow":
            return ([["inbound", ip]], ip) if show["way"] == "in" else ([], "")
        if show["way"] == "out":
            warn = ([["self", ""]] if ip and ip == who else []) + [["vital", vital[x]] for x in (ip, show["value"]) if x in vital] + ([] if ip else [["everyone", ""]])
        return warn, (ip or show["value"]) if warn else ""

    @staticmethod
    def _create(g, body):
        """Là où les réponses passent déjà, la passerelle refuse « autoriser le retour » : la règle est alors créée sans, si ce passage se vérifie."""
        try:
            return g.official("POST", "firewall/policies", body)
        except HttpError as x:
            if x.status != 400 or "return traffic" not in x.text.lower() or not body["action"].get("allowReturnTraffic"):
                raise
            a, b = (body[k]["zoneId"] for k in ("source", "destination"))
            if not any(_replies(p, a, b) for p in g.items("firewall/policies")):
                raise
        body["action"]["allowReturnTraffic"] = False
        return g.official("POST", "firewall/policies", body)

    def _post(self, g, body, show, about, end):
        """Création, placement en premier, puis relecture : une règle incomplète ou mal placée est retirée."""
        find = lambda: self._policy(g, name=body["name"])
        order = "firewall/policies/ordering?sourceFirewallZoneId={}&destinationFirewallZoneId={}".format(*(body[k]["zoneId"] for k in ("source", "destination")))
        read = lambda: g.official("GET", order).get("orderedFirewallPolicyIds") or {}

        def send():
            i = self._create(g, body).get("id")
            if not isinstance(i, str):
                raise Refus("unexpected")
            o = read()
            rest = lambda k: [x for x in o.get(k) or [] if x != i]
            g.official("PUT", order, {"orderedFirewallPolicyIds": {"beforeSystemDefined": [i, *rest("beforeSystemDefined")], "afterSystemDefined": rest("afterSystemDefined")}})

        def bad(row):
            why = "order"
            try:
                why = "altered" if not within({k: body[k] for k in ("enabled", *SCOPE) if body.get(k)}, row) else "" if (read().get("beforeSystemDefined") or [""])[0] == row["_id"] else "order"
                if not why:
                    return ""
            except Exception:
                pass
            try:
                g.official("DELETE", "firewall/policies/" + row["_id"])
                return why + "-left" if self._policy(g, row["_id"]) else why
            except Exception:
                return why + "-left"
        keep = {"show": show, "about": about}
        return {"send": send, "check": find, "bad": bad, "undo": ("rule.close", {"id": "", **keep}),
                "expire": {"id": "", "at": end, "err": "", "next": 0, "rule": {"policy": body["name"], "name": show["value"], "dst_port": show["port"], "body": {k: body[k] for k in SCOPE if body.get(k)}, **keep}} if end else None}

    @staticmethod
    def _policy(g, i="", name=""):
        p = next((p for p in g.items("firewall/policies") if (p.get("id") == i if i else p.get("name") == name) and str(p.get("name")).startswith(MARK)), None)
        return p and {**p, "_id": p["id"]}

    def _rule_close(self, g, a, who, kind):
        p = self._policy(g, a["id"]) if a.get("id") else None
        if not p:
            raise Refus("unknown")
        with self.m:
            end = next((e["at"] for e in self.d["expires"] if e["id"] == p["_id"]), 0)
        keep = {k: a[k] for k in ("show", "about")}
        raw = {k: v for k, v in p.items() if k not in ("_id", "id", "index", "metadata")}
        return {"about": a["about"], "before": a["show"], "after": {}, "ends": p["_id"], "undo": ("rule.restore", {"raw": raw, "until": end, **keep}),
                "send": lambda: g.official("DELETE", "firewall/policies/" + p["_id"]), "check": lambda: None if self._policy(g, p["_id"]) else {"_id": p["_id"]}}

    def _rule_restore(self, g, a, who, kind):
        if a["until"] and a["until"] <= self.clock():
            raise Refus("expired")
        warn, strong = self._stakes(a["show"], a["about"], who)
        return {"about": a["about"], "before": {}, "after": a["show"], "warn": warn, "strong": strong, **self._post(g, zoned(a["raw"]), a["show"], a["about"], a["until"])}

    def _rule_end(self, g, x):
        """Échéance d'une règle : (préparation du retrait, « changed » ou « gone » s'il n'y a plus rien à retirer)."""
        r = x["rule"]
        p = self._policy(g, x["id"], r["policy"])
        if not p or not within(zoned(r["body"]), p):
            return None, "changed" if p else "gone"
        return self._rule_close(g, {"id": p["_id"], "show": r["show"], "about": r["about"]}, "", ""), ""

    # appareil envoyé dans un client VPN

    @staticmethod
    def _routes(g):
        try:
            routes = g.v2("GET", "trafficroutes")
        except HttpError as x:
            if x.status == 404:
                raise Refus("novpn") from None
            raise
        if not isinstance(routes, list) or not all(isinstance(r, dict) for r in routes):
            raise Refus("unexpected")
        return routes, {n["_id"]: n.get("name") or n["_id"] for n in g.read("rest/networkconf") if n.get("purpose") == "vpn-client" and n.get("_id")}

    @staticmethod
    def _macs(r):
        return [str(t.get("client_mac")).lower() for t in r.get("target_devices") or [] if isinstance(t, dict)]

    def vpn(self):
        """Clients VPN de la passerelle (nom seulement) et appareils que NetStat y a envoyés."""
        try:
            routes, nets = self._routes(self.gate())
        except Refus as x:
            if x.motif == "novpn":
                return {"list": [], "on": {}}
            raise
        return {"list": [{"id": i, "name": n} for i, n in nets.items()],
                "on": {m: {"id": r.get("network_id"), "strict": bool(r.get("kill_switch_enabled"))} for r in routes if r.get("enabled") for m in self._macs(r) if r.get("description") == MARK + m}}

    def _vpn(self, g, a, who, kind):
        mac, u = self._user(g, a)
        if any(d.get("mac") == mac for d in g.read("stat/device")):
            raise Refus("gateway")
        routes, nets = self._routes(g)
        to, strict = a.get("vpn") or "", bool(a.get("strict"))
        if to and (not isinstance(to, str) or to not in nets):
            raise Refus("vpn", "vpn")
        mine = next((r for r in routes if r.get("description") == MARK + mac and self._macs(r) == [mac]), None)
        was = mine if mine and mine.get("enabled") else {}
        old, tight = was.get("network_id") or "", bool(was.get("kill_switch_enabled"))
        if (old, tight if old else False) == (to, strict if to else False):
            raise Refus("same")
        sta, vital = next((c for c in g.read("stat/sta") if c.get("mac") == mac), None), self.vital()
        about = self._about(mac, u, sta)
        ip = about["ip"]
        warn = ([["self", ""]] if ip and ip == who else []) + ([["vital", vital[ip]]] if ip in vital else [])
        strong = ip if warn else ""
        warn += [["otherroute", str(r.get("description") or "")] for r in routes if r is not mine and r.get("enabled") and mac in self._macs(r)]
        body = {**(mine or {"description": MARK + mac, "domains": [], "ip_addresses": [], "ip_ranges": [], "regions": [], "matching_target": "INTERNET", "next_hop": "", "target_devices": [{"client_mac": mac, "type": "CLIENT"}]}),
                **({"enabled": True, "network_id": to, "kill_switch_enabled": strict} if to else {"enabled": False})}
        show = lambda i, s: {"vpn": nets.get(i, i), "strict": s} if i else {"vpn": ""}
        ok = lambda r: r.get("description") == MARK + mac and within({k: body[k] for k in ("enabled", "network_id", "kill_switch_enabled", "matching_target", "target_devices") if k in body}, r)
        return {"about": about, "before": show(old, tight), "after": show(to, strict), "warn": warn, "strong": strong, "undo": ("vpn", {"mac": mac, "vpn": old, "strict": tight}),
                "send": lambda: g.v2("PUT", "trafficroutes/" + mine["_id"], body) if mine else g.v2("POST", "trafficroutes", body),
                "check": lambda: next((r for r in self._routes(g)[0] if ok(r)), None)}
