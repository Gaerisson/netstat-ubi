"""Vérifier que la passerelle journalise tout, compléter ce qui manque, revenir en arrière.

Rien ici ne change ce qui passe ou ce qui est bloqué : la case « Syslog Logging » des règles intégrées est cochée, entrée
comprise. Si la passerelle refuse d'y toucher, une règle est créée, seulement là où elle autorise déjà tout, après toutes
les règles de l'utilisateur. Jamais de règle créée pour l'entrée : autoriser ouvrirait le réseau, bloquer couperait les
ouvertures de ports.
"""
from .gate import Refus, _ip
from .net import HttpError, code as motif
from .rules import MARK, SCOPE, Rules, within

EVENTS = ("firewall_default_policy", "security_detections", "triggers")      # ce que NetStat lit dans le journal : pare-feu et sécurité
JOURNAL = MARK + "Journal "


def syslog(rows):
    """Réglage « journal vers un serveur » de la passerelle. `server` : adresse servie en ce moment, vide si rien ne part."""
    r = next((x for x in rows if x.get("key") == "rsyslogd"), None)
    if not r or not isinstance(r.get("_id"), str) or not isinstance(r.get("enabled"), bool) or not isinstance(r.get("ip", ""), str) or not isinstance(r.get("port", ""), (int, str)):
        raise Refus("unexpected")
    on = r["enabled"] and not r.get("this_controller") and r.get("ip")
    l = r.get("contents")
    return {"row": r, "server": f"{r['ip']}:{r.get('port') or 514}" if on else "", "events": l if isinstance(l, list) and all(isinstance(x, str) for x in l) else None}


def _dest(a):
    ip, port = _ip(a.get("ip")) if isinstance(a.get("ip"), str) else None, a.get("port")
    if not ip or not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        raise Refus("ip", "ip")
    if type(port) is not int or not 0 < port < 65536:
        raise Refus("port", "port")
    return str(ip), port


def _new(s, ip="", port=0):
    """Champs à écrire : l'adresse si elle est donnée, et toujours les événements lus par NetStat."""
    new = {"enabled": True, "ip": ip, "port": port, **({"this_controller": False} if "this_controller" in s["row"] else {})} if ip else {}
    return {**new, **({"contents": s["events"] + [x for x in EVENTS if x not in s["events"]]} if s["events"] is not None else {})}


_end = lambda p, k: (p.get(k) or {}).get("zoneId")
_pair = lambda p: (_end(p, "source"), _end(p, "destination"))
_act = lambda p: (p.get("action") or {}).get("type")
_origin = lambda p: (p.get("metadata") or {}).get("origin")
_fresh = lambda p: not p.get("connectionStateFilter") or "NEW" in p["connectionStateFilter"]


def _whole(p):
    """Cette règle attrape-t-elle toute nouvelle connexion qui arrive jusqu'à elle ?"""
    ip = p.get("ipProtocolScope") or {}
    return (_fresh(p) and not any((p.get(k) or {}).get("trafficFilter") for k in ("source", "destination")) and not ip.get("protocolFilter") and ip.get("ipVersion", "IPV4_AND_IPV6") == "IPV4_AND_IPV6"
            and not p.get("ipsecFilter") and (p.get("schedule") or {}).get("mode", "ALWAYS") == "ALWAYS")


def _order(g, pair, new=None):
    path = "firewall/policies/ordering?sourceFirewallZoneId={}&destinationFirewallZoneId={}".format(*pair)
    o = g.official("PUT", path, {"orderedFirewallPolicyIds": new}) if new else g.official("GET", path)
    o = o.get("orderedFirewallPolicyIds") or {}
    return {k: list(o.get(k) or []) for k in ("beforeSystemDefined", "afterSystemDefined")}


class Logs(Rules):
    """À mêler à Actions."""

    last = ""           # dernière phrase de refus de la passerelle, pour la montrer
    locked = frozenset()        # règles intégrées que la passerelle a refusé de journaliser

    def _audit(self, g, soft=False):
        """`soft` : une lecture refusée au compte est signalée sans cacher les autres ; pour écrire, il faut tout lire."""
        no = []

        def part(f, *ks):
            try:
                return f()
            except HttpError as x:
                if not soft or motif(x) not in ("auth", "readonly"):
                    raise
                no.append(x)
                return None, [{"k": k, "name": "", "state": "denied", "why": ""} for k in ks]
        (s, l), (_, fw), (_, rules) = part(lambda: self._sent(g), "syslog", "default"), part(lambda: (None, self._opened(g)), "forward"), part(lambda: (None, self._ruled(g)), "zones")
        if len(no) == 3:
            raise no[0]
        return s, [*l, *fw, *rules]

    @staticmethod
    def _sent(g):
        s = syslog(g.read("get/setting"))
        return s, [{"k": "syslog", "name": "", "state": "ok" if s["server"] else "off", "why": ""},
                   {"k": "default", "name": "", "state": "manual" if s["events"] is None else "ok" if set(EVENTS) <= set(s["events"]) else "off", "why": ""}]

    @staticmethod
    def _opened(g):
        fw = [r for r in g.read("rest/portforward") if r.get("enabled") and isinstance(r.get("_id"), str)]
        return [{"k": "forward", "name": str(r.get("name") or r.get("dst_port") or ""), "state": "ok" if r.get("log") else "off", "why": "", "id": r["_id"]} for r in fw]

    def _ruled(self, g):
        try:
            zones = self._zones(g)[2]
        except Refus as x:
            if x.motif != "nozones":
                raise
            return [{"k": "zones", "name": "", "state": "manual", "why": "nozones"}]
        rows = [p for p in g.items("firewall/policies") if isinstance(p.get("id"), str)]
        on = [p for p in rows if p.get("enabled")]
        l = [{"k": "rule", "name": str(p.get("name") or ""), "state": "ok" if p.get("loggingEnabled") else "off", "why": "", "id": p["id"]} for p in on if _origin(p) == "USER_DEFINED"]
        low = lambda z: str(z.get("name")).lower()
        for a in zones:
            for b in zones:
                nets = lambda z: len(z.get("networkIds") or [])
                # jamais ce que la passerelle envoie : le journal lui-même en fait partie, chaque ligne en ferait naître une autre
                if low(a) == "gateway" or not (nets(a) or low(a) in ("external", "vpn")) or not (nets(b) or low(b) in ("external", "vpn", "gateway")) or a is b and nets(a) < 2:
                    continue
                pair = a["id"], b["id"]
                here = [p for p in on if _pair(p) == pair]
                own = next((p for p in here if _origin(p) == "SYSTEM_DEFINED" and _whole(p)), None)
                # règles intégrées ciblées : ouvertures de port acceptées, réseaux isolés ; ni les retours, ni les connexions invalides, ni les services de la passerelle
                for p in here:
                    if p is not own and _origin(p) != "USER_DEFINED" and _fresh(p) and (_act(p) != "ALLOW" or low(a) == "external" and low(b) != "gateway"):
                        ok, no = bool(p.get("loggingEnabled")), p["id"] in self.locked
                        l.append({"k": "rule", "name": str(p.get("name") or ""), "state": "ok" if ok else "manual" if no else "off", "why": "locked" if no and not ok else "", "id": p["id"], "own": True})
                last = _act(own) if own else "ALLOW" if (low(a), low(b)) == ("internal", "external") else ""
                if not last or last == "ALLOW" and "gateway" == low(b):
                    continue
                name = f"{JOURNAL}{a['name']} vers {b['name']}"
                x = {"k": "pair", "name": f"{a['name']} → {b['name']}", "state": "missing", "why": "", "pair": pair, "rule": name}
                full = [p for p in here if _whole(p)]
                if any(p.get("loggingEnabled") for p in full):
                    x["state"] = "ok"
                elif any(_origin(p) == "USER_DEFINED" for p in full):
                    continue                # la règle elle-même est déjà dans la liste, à journaliser
                elif own and own["id"] not in self.locked:
                    x.update(state="off", id=own["id"])
                elif last != "ALLOW" or low(a) == "external":
                    x.update(state="manual", why="locked")
                elif any(p.get("name") == name for p in rows):
                    x.update(state="manual", why="paused")
                elif {p["id"] for p in here if _act(p) != "ALLOW" and _fresh(p)} - set(_order(g, pair)["beforeSystemDefined"]):
                    x.update(state="manual", why="behind")
                l.append(x)
        return l

    def logs(self):
        """État des journaux de la passerelle, en lecture seule."""
        g = self.gate()
        s, l = self._audit(g, True)
        denied = "part" if any(x["state"] == "denied" for x in l) else ""
        if denied:
            try:
                denied = "readonly" if g.rights() == "no" else denied
            except Exception:
                pass
        return {"denied": denied, "last": self.last, "list": [{k: x[k] for k in ("k", "name", "state", "why")} for x in l], "server": s["server"] if s else "", "n": sum(x["state"] in ("off", "missing") for x in l)}

    def _journal(self, g, x):
        """Crée la règle éteinte, la range après celles de l'utilisateur, puis l'allume. Au moindre écart, elle est retirée."""
        body = {"enabled": False, "name": x["rule"], "description": "NetStat Ubi", "loggingEnabled": True, "action": {"type": "ALLOW", "allowReturnTraffic": True}, "source": {"zoneId": x["pair"][0]},
                "destination": {"zoneId": x["pair"][1]}, "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "connectionStateFilter": ["NEW"]}
        i = ""
        try:
            i = self._create(g, body).get("id")
            if not isinstance(i, str):
                raise Refus("unexpected")
            o = {k: [y for y in v if y != i] for k, v in _order(g, x["pair"]).items()}
            _order(g, x["pair"], {**o, "beforeSystemDefined": [*o["beforeSystemDefined"], i]})
            if _order(g, x["pair"])["beforeSystemDefined"] != [*o["beforeSystemDefined"], i]:
                raise Refus("order")
            body["enabled"] = True
            g.official("PUT", "firewall/policies/" + i, body)
            if not within({k: body[k] for k in ("enabled", "loggingEnabled", *SCOPE)}, self._policy(g, i) or {}):
                raise Refus("altered")
            return i
        except Exception:
            p = self._policy(g, name=x["rule"])          # une réponse perdue peut avoir créé la règle quand même
            if p:
                g.official("DELETE", "firewall/policies/" + p["_id"])
            raise

    @staticmethod
    def _forward(g, i, on):
        r = next((r for r in g.read("rest/portforward") if r.get("_id") == i), None)
        if r:
            g.write("PUT", "rest/portforward/" + i, {**r, "log": on})

    @staticmethod
    def _each(jobs):
        """Une étape refusée n'empêche pas les autres ; renvoie la première erreur."""
        err = None
        for f in jobs:
            try:
                f()
            except Exception as x:
                err = err or x
        return err

    def _logs_set(self, g, a, who, kind):
        s, l = self._audit(g)
        todo = {k: [x for x in l if x["k"] == k and x["state"] in ("off", "missing")] for k in ("syslog", "default", "forward", "rule", "pair")}
        todo["rule"], todo["pair"] = todo["rule"] + [x for x in todo["pair"] if "id" in x], [x for x in todo["pair"] if "id" not in x]
        if not any(todo.values()):
            raise Refus("same")
        new = _new(s, *(_dest(a) if not s["server"] else ()))
        write = todo["syslog"] or todo["default"]
        done = {"syslog": {}, "rules": [], "forwards": [], "made": []}

        def set_syslog():
            g.write("PUT", "rest/setting/rsyslogd/" + s["row"]["_id"], {**s["row"], **new})
            done["syslog"] = {k: s["row"].get(k) for k in new}

        def rule(x):
            try:
                r = g.official("PATCH", "firewall/policies/" + x["id"], {"loggingEnabled": True})
                if (x["k"] == "pair" or x.get("own")) and (r or {}).get("loggingEnabled") is False:
                    raise HttpError(400)
            except HttpError as e:
                if (x["k"] == "pair" or x.get("own")) and 400 <= e.status < 500 and e.status not in (401, 403, 429):
                    self.locked = self.locked | {x["id"]}
                raise
            done["rules"].append(x["id"])

        def forward(x):
            self._forward(g, x["id"], True)
            done["forwards"].append(x["id"])

        def send():
            err = self._each([*([set_syslog] if write else []), *(lambda x=x: rule(x) for x in todo["rule"]), *(lambda x=x: forward(x) for x in todo["forward"]),
                              *(lambda x=x: done["made"].append(self._journal(g, x)) for x in todo["pair"])])
            self.last = (getattr(err, "text", "") or motif(err)) if err else ""
            if err and not any(done.values()):
                raise err
        seen = []

        def check():
            seen.append(1)
            left = sum(x["state"] in ("off", "missing") for x in self._audit(g)[1])
            return {"_id": "", "left": left} if any(done.values()) and (not left or len(seen) > 2) else None
        names = lambda k: ", ".join(x["rule"] if k == "pair" else x["name"] for x in todo[k])
        show = {k: v for k, v in {"log_rules": names("rule"), "log_forwards": names("forward"), "log_new": names("pair")}.items() if v}
        to = s["server"] or f"{new['ip']}:{new['port']}"
        count = lambda l: {"events": len(l)} if l is not None else {}
        return {"about": {"name": "", "ip": ""}, "before": {"server": s["server"], **count(s["events"]), **dict.fromkeys(show, "")}, "after": {"server": to, **count(new.get("contents")), **show},
                "warn": [["logs-volume", ""]] + ([["logs-allow", ""]] if todo["pair"] else []) + ([["syslog-events", ""]] if s["events"] is None else []),
                "undo": ("logs.restore", done), "send": send, "check": check, "bad": lambda row: "partial" if row["left"] else ""}

    def _logs_restore(self, g, a, who, kind):
        s, raw = syslog(g.read("get/setting")), a["syslog"]
        old = syslog([{**s["row"], **raw}])
        fw = [r for r in g.read("rest/portforward") if r.get("_id") in a["forwards"] and r.get("log")]
        rows = [p for p in g.items("firewall/policies") if p.get("id") in (*a["rules"], *a["made"])] if a["rules"] or a["made"] else []
        rules, made = [p for p in rows if p["id"] in a["rules"] and p.get("loggingEnabled")], [p for p in rows if p["id"] in a["made"] and str(p.get("name")).startswith(MARK)]
        names = lambda l: ", ".join(dict.fromkeys(str(x.get("name") or "") for x in l))
        show = {k: v for k, v in {"log_rules": names(rules), "log_forwards": names(fw), "log_new": names(made)}.items() if v}
        count = lambda x: {"events": len(x["events"])} if x["events"] is not None else {}

        def send():
            err = self._each([*(lambda p=p: g.official("DELETE", "firewall/policies/" + p["id"]) for p in made), *(lambda p=p: g.official("PATCH", "firewall/policies/" + p["id"], {"loggingEnabled": False}) for p in rules),
                              *(lambda r=r: self._forward(g, r["_id"], False) for r in fw), *([lambda: g.write("PUT", "rest/setting/rsyslogd/" + s["row"]["_id"], {**s["row"], **raw})] if raw else [])])
            if err:
                raise err

        def check():
            now = {p.get("id"): p for p in g.items("firewall/policies")} if rows else {}
            ports = {r.get("_id"): r for r in g.read("rest/portforward")}
            ok = (not any(p["id"] in now for p in made) and not any(now.get(p["id"], {}).get("loggingEnabled") for p in rules) and not any(ports.get(r["_id"], {}).get("log") for r in fw)
                  and within(raw, syslog(g.read("get/setting"))["row"]))
            return {"_id": ""} if ok else None
        return {"about": {"name": "", "ip": ""}, "before": {"server": s["server"], **count(s), **show}, "after": {"server": old["server"], **count(old), **dict.fromkeys(show, "")},
                "warn": [["syslog-stop", ""]] if s["server"] and not old["server"] else [], "send": send, "check": check}
