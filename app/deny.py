"""Liste noire d'adresses : deux listes sur la passerelle (IPv4, IPv6) et des règles qui les bloquent dans les deux sens.

Ce que l'utilisateur a validé est gardé ici ; seul le contenu des listes connues qu'il a choisies se rafraîchit ensuite."""
import hashlib
import ipaddress
import json

from .gate import Refus, networks
from .logs import Logs, _order
from .modules.intel import LISTS, PRIV
from .net import code as motif
from .rules import MARK, within

NAME = MARK + "liste noire"
TYPE = {4: "IPV4_ADDRESSES", 6: "IPV6_ADDRESSES"}
WIDE = {4: 8, 6: 16}        # un bloc plus large couperait une part d'Internet
HAND, CAP = 500, 10000
EVERY, AGAIN = 12 * 3600, 3600


def _say(n):
    return str(n.network_address if n.prefixlen == n.max_prefixlen else n)


def _net(x):
    try:
        return ipaddress.ip_network(x.strip(), strict=False) if isinstance(x, str) else None
    except ValueError:
        return None


def _hits(n, m):
    return n.version == m.version and n.overlaps(m)


def _digest(items):
    return hashlib.sha256("\n".join(sorted(items)).encode()).hexdigest()[:16]


def _held(row):
    """Contenu d'une liste de la passerelle, écrit comme le nôtre."""
    l = [i if isinstance(i, dict) else {} for i in row.get("items") or []]
    return {_say(n) if (n := _net(i.get("value"))) else json.dumps(i, sort_keys=True) for i in l}


class Deny(Logs):
    """À mêler à Actions. `feeds()` donne les listes connues déjà chargées : {nom: [adresses]}."""
    feeds = dict

    @property
    def denied(self):
        return self.d.get("deny") or {"ips": [], "lists": []}

    # ce qui doit être bloqué

    def _deny_safe(self, l, home=()):
        """Entrées d'une liste connue qu'on peut bloquer : rien de privé, de trop large, ni de vital."""
        keep = [n for x in self.vital() if (n := _net(x))] + list(home)
        l = [n for x in l if (n := _net(x)) and n.prefixlen >= WIDE[n.version]]
        return [n for n in l if not any(_hits(n, m) for m in (*PRIV, *keep))]

    def _deny_aim(self, conf, home):
        """{4: adresses, 6: adresses}, sans doublon. Une liste choisie mais pas chargée arrête tout : la vider en silence rouvrirait ce qu'elle bloque."""
        feeds, l = self.feeds() if conf["lists"] else {}, [_net(x["ip"]) for x in conf["ips"]]
        for k in conf["lists"]:
            got = self._deny_safe(feeds.get(k) or [], home)
            if not got:
                raise Refus("feed")
            l += got
        aim = {v: {_say(n) for n in ipaddress.collapse_addresses(n for n in l if n.version == v)} for v in TYPE}
        if any(len(x) > CAP for x in aim.values()):
            raise Refus("denymany")
        return aim

    def _deny_args(self, a, home):
        ips, lists = a.get("ips"), a.get("lists")
        if not isinstance(ips, list) or not all(isinstance(x, dict) for x in ips):
            raise Refus("ip", "ip")
        if not isinstance(lists, list) or not all(isinstance(x, str) and x in LISTS for x in lists):
            raise Refus("denylist")
        if len(ips) > HAND:
            raise Refus("denymany")
        out = {}
        for x in ips:
            n = _net(x.get("ip"))
            if not n:
                raise Refus("ip", "ip")
            if n.prefixlen < WIDE[n.version] or any(_hits(n, m) for m in (*PRIV, *home)):
                raise Refus("denyip", "ip")
            out[_say(n)] = " ".join(str(x.get("note") or "").split())[:80]
        return {"ips": [{"ip": k, "note": v} for k, v in out.items()], "lists": [k for k in LISTS if k in lists]}

    # ce qui est sur la passerelle

    def _deny_now(self, g):
        by, _, zones = self._zones(g)
        far, near = by["external"], [z for z in zones if z.get("networkIds") or z is by["internal"]]
        near = [z for z in near if z is not far]
        gate = [by["gateway"]] if by.get("gateway") and by["gateway"] not in near else []
        return {"pairs": [(z, far, True) for z in near] + [(far, z, False) for z in near + gate],
                "rules": [p for p in g.items("firewall/policies") if str(p.get("name")).startswith(NAME)],
                "lists": {v: [l for l in g.items("traffic-matching-lists") if l.get("type") == t and str(l.get("name")).startswith(NAME)] for v, t in TYPE.items()}}

    @staticmethod
    def _deny_body(v, pair, i):
        a, b, out = pair
        side = lambda z, on: {"zoneId": z["id"], **({"trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": {"type": "TRAFFIC_MATCHING_LIST", "trafficMatchingListId": i, "matchOpposite": False}}} if on else {})}
        return {"enabled": True, "name": f"{NAME} v{v} {a.get('name')} - {b.get('name')}"[:80], "description": "NetStat Ubi", "loggingEnabled": True, "action": {"type": "BLOCK"},
                "source": side(a, not out), "destination": side(b, out), "ipProtocolScope": {"ipVersion": f"IPV{v}"}, **({} if out else {"connectionStateFilter": ["NEW", "INVALID"]})}

    def _deny_sort(self, now, used):
        """Règles attendues pour les familles `used` : [corps, règle en place ou None], puis les règles en trop."""
        want, extra = [], list(now["rules"])
        for v in used:
            i = now["lists"][v][0]["id"] if now["lists"][v] else ""
            for pair in now["pairs"]:
                body = self._deny_body(v, pair, i)
                same = [p for p in extra if (p.get("ipProtocolScope") or {}).get("ipVersion") == f"IPV{v}" and all((p.get(k) or {}).get("zoneId") == body[k]["zoneId"] for k in ("source", "destination"))]
                row = next((p for p in same if within(body, p)), same[0] if same else None)
                if row:
                    extra.remove(row)
                want.append((body, row))
        return want, extra

    @staticmethod
    def _deny_order(g, want):
        """Couples de zones où nos règles ne passent pas en premier : (couple, nos règles, ordre complet)."""
        l = {}
        for body, row in want:
            if row:
                l.setdefault((body["source"]["zoneId"], body["destination"]["zoneId"]), []).append(row["id"])
        for pair, ours in l.items():
            o = _order(g, pair)
            if set(o["beforeSystemDefined"][:len(ours)]) != set(ours):
                yield pair, ours, o

    def _deny_left(self, g, sums, order=False):
        """Combien d'éléments ne sont pas comme validés. `sums` : empreinte attendue par famille."""
        now = self._deny_now(g)
        used = [v for v in TYPE if sums.get(str(v))]
        want, extra = self._deny_sort(now, used)
        n = len(extra) + sum(not row or not within(body, row) for body, row in want)
        for v in TYPE:
            l = now["lists"][v]
            n += (not l or _digest(_held(l[0])) != sums[str(v)]) + len(l[1:]) if v in used else len(l)
        return n + (len(list(self._deny_order(g, want))) if order else 0)

    # écriture

    def _deny_rule(self, g, body, row):
        """Règle créée éteinte, relue, puis allumée : sans son filtre d'adresses, elle bloquerait tout le trafic."""
        off, new = {**body, "enabled": False}, not row
        i = row["id"] if row else ""
        try:
            if new:
                i = g.official("POST", "firewall/policies", off).get("id")
                if not isinstance(i, str):
                    raise Refus("unexpected")
            else:
                g.official("PUT", "firewall/policies/" + i, off)
            if not within(off, self._policy(g, i) or {}):
                raise Refus("altered")
            g.official("PUT", "firewall/policies/" + i, body)
        except Exception:
            p = self._policy(g, name=body["name"])          # une réponse perdue peut avoir créé la règle quand même
            if p:
                g.official("DELETE", "firewall/policies/" + p["_id"])
            raise

    def _deny_apply(self, g, aim):
        """Listes, règles, ordre, puis retrait de ce qui ne sert plus. Rend (écritures réussies, première erreur)."""
        done, bad = [], []

        def go(f, *a):
            try:
                f(*a)
                done.append(1)
            except Exception as x:
                bad.append(x)
        now, used = self._deny_now(g), [v for v in TYPE if aim[v]]
        for v in used:
            body = {"type": TYPE[v], "name": f"{NAME} IPv{v}", "items": [{"type": "SUBNET" if "/" in x else "IP_ADDRESS", "value": x} for x in sorted(aim[v])]}
            row = next(iter(now["lists"][v]), None)
            if not row:
                go(g.official, "POST", "traffic-matching-lists", body)
            elif _held(row) != aim[v]:
                go(g.official, "PUT", "traffic-matching-lists/" + row["id"], body)
        now = self._deny_now(g)
        want, extra = self._deny_sort(now, [v for v in used if now["lists"][v]])
        for body, row in want:
            if not row or not within(body, row):
                go(self._deny_rule, g, body, row)
        for p in extra:
            go(g.official, "DELETE", "firewall/policies/" + p["id"])
        now = self._deny_now(g)
        want, _ = self._deny_sort(now, [v for v in used if now["lists"][v]])
        for pair, ours, o in list(self._deny_order(g, want)):
            rest = {k: [i for i in l if i not in ours] for k, l in o.items()}
            go(_order, g, pair, {**rest, "beforeSystemDefined": [*ours, *rest["beforeSystemDefined"]]})
        for v in TYPE:
            for l in now["lists"][v][1 if v in used else 0:]:
                go(g.official, "DELETE", "traffic-matching-lists/" + l["id"])
        return len(done), bad[0] if bad else None

    def _deny_set(self, g, a, who, kind):
        home = [n["net"] for n in networks(g.read("rest/networkconf"))]
        old, new = self.denied, self._deny_args(a, home)
        aim = self._deny_aim(new, home)
        sums = {str(v): _digest(x) for v, x in aim.items() if x}
        left = self._deny_left(g, sums, True)
        if not left and all(old[k] == new[k] for k in ("ips", "lists")):
            raise Refus("same")
        was, now = ({x["ip"]: x["note"] for x in c["ips"]} for c in (old, new))
        some = lambda l: ", ".join(l[:8]) + (f" +{len(l) - 8}" if len(l) > 8 else "")
        diff = {"deny_add": some([k for k in now if k not in was]), "deny_del": some([k for k in was if k not in now]), "deny_note": some([k for k in now if k in was and now[k] != was[k]])}
        vital, warn, strong = self.vital(), [], ""
        hand = [_net(k) for k in now]
        for ip, w in [(ip, ["vital", n]) for ip, n in vital.items()] + [(who, ["self", ""])]:
            if (m := _net(ip)) and any(_hits(n, m) for n in hand):
                warn, strong = [*warn, w], ip
        if new["lists"]:
            warn.append(["deny-auto", ""])
        kept, seen = [], []

        def send():
            n, err = self._deny_apply(g, aim) if left else (1, None)
            if err and not n:
                raise err
            with self.m:
                t = self.clock()
                self.d["deny"] = {**new, "n": sum(map(len, aim.values())), "sums": sums, "at": t, "next": t + EVERY, "err": ""} if sums else None
                self._save()
            kept.append(1)

        def check():
            seen.append(1)
            n = self._deny_left(g, sums, True)
            return {"_id": "", "left": n} if kept and (not n or len(seen) > 2) else None
        return {"about": {"name": "", "ip": ""}, "before": {"deny_n": old.get("n", 0), "deny_lists": ", ".join(old["lists"])},
                "after": {"deny_n": sum(map(len, aim.values())), "deny_lists": ", ".join(new["lists"]), **{k: v for k, v in diff.items() if v}}, "warn": warn, "strong": strong,
                "undo": ("deny.set", {k: old[k] for k in ("ips", "lists")}), "send": send, "check": check, "bad": lambda row: "partial" if row["left"] else ""}

    # rafraîchissement et vue

    def _deny_fresh(self):
        """Remet à jour le contenu des listes connues déjà validées. Ne crée ni ne supprime jamais rien."""
        c = self.d.get("deny")
        if not c or not c["lists"] or c["next"] > self.clock():
            return
        with self.busy:
            c, at, err = self.d.get("deny"), self.clock(), ""
            if not c:
                return
            up = {}
            try:
                g = self.gate()
                aim, now = self._deny_aim(c, [n["net"] for n in networks(g.read("rest/networkconf"))]), self._deny_now(g)
                sums = dict(c["sums"])
                for v in TYPE:
                    row = next(iter(now["lists"][v]), None)
                    if str(v) in sums and (not row or not now["rules"]):
                        raise Refus("gone")
                    if aim[v] and not row:
                        err = "partial"         # première adresse de cette famille : il faudrait de nouvelles règles, donc un accord
                    elif aim[v]:
                        if _held(row) != aim[v]:
                            g.official("PUT", "traffic-matching-lists/" + row["id"], {"type": TYPE[v], "name": row["name"], "items": [{"type": "SUBNET" if "/" in x else "IP_ADDRESS", "value": x} for x in sorted(aim[v])]})
                        sums[str(v)] = _digest(aim[v])
                up = {"sums": sums, "at": at, "n": sum(len(aim[v]) for v in TYPE if str(v) in sums)}
            except Exception as x:
                err = motif(x)
            with self.m:
                c.update(up, err=err, next=at + (EVERY if up else AGAIN))
                self._save()

    def deny(self):
        """État réel : ce qui a été validé, et ce qui manque sur la passerelle."""
        c, feeds = self.d.get("deny") or {}, self.feeds()
        return {"ips": c.get("ips", []), "lists": c.get("lists", []), "n": c.get("n", 0), "at": c.get("at"), "err": c.get("err", ""), "left": self._deny_left(self.gate(), c.get("sums", {})),
                "feeds": [{"id": k, "n": len(self._deny_safe(feeds[k]))} for k in LISTS if feeds.get(k)]}
