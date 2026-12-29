"""Actions sur la passerelle UniFi : aperçu, écriture, relecture, journal, annulation.

Rien ici ne sert à la lecture de la page. Les écritures partent avec une clé à part, seulement une fois le code saisi."""
import hashlib
import hmac
import ipaddress
import itertools
import json
import os
import re
import secrets
import threading
import time

from .config import Tries
from .gate import MAC, Gate, Refus, _ip, networks, ports  # Gate : repris par server.py
from .net import HttpError, code as motif
from .rules import Rules

OPEN = 600        # durée d'ouverture après un code juste, en secondes


class Lock:
    """Code d'action : dix minutes de modifications, puis il se referme."""
    def __init__(self, conf, clock=time.time):
        self.conf, self.clock, self.tries, self.open, self.lock = conf, clock, Tries(5, 40, clock), {}, threading.Lock()

    @staticmethod
    def _id(tok):
        return hashlib.sha256((tok or "").encode()).hexdigest()

    def set(self, code):
        self.conf.set_code(code)
        with self.lock:
            self.open.clear()

    def unlock(self, ip, code):
        s = self.tries.attempt(ip, lambda: self.conf.check(code, ("actions", "code")))
        return (s, self.token()) if s == 200 else (s, "")

    def token(self):
        tok, now = secrets.token_urlsafe(32), self.clock()
        with self.lock:
            self.open = {k: t for k, t in self.open.items() if t > now} | {self._id(tok): now + OPEN}
        return tok

    def left(self, tok):
        """Secondes restantes, 0 si c'est fermé."""
        with self.lock:
            return max(0, round(self.open.get(self._id(tok), 0) - self.clock()))

    def close(self, tok):
        with self.lock:
            self.open.pop(self._id(tok), None)


ADMIN = {21, 22, 23, 135, 137, 138, 139, 161, 389, 445, 623, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5901, 5985, 5986, 6379, 6443, 8006, 8007, 8291, 8443, 9000, 9090, 9200, 9443, 10000, 11211, 27017}
WANS = ("wan", "wan2", "both")
NEED = {"dst_port", "fwd", "fwd_port", "proto", "enabled"}      # sans ces champs, le format des règles n'est pas celui que l'on connaît
SAME = ("pfwd_interface", "dst_port", "fwd", "fwd_port", "proto")
KEEP = 200        # entrées du journal
FRESH = 120       # durée de vie d'un aperçu, en secondes


def _admin(s):
    return any(a <= p <= b for a, b in ports(s) or [(1, 65535)] for p in ADMIN)


def _fixed(u):
    return u.get("fixed_ip") or "" if u.get("use_fixedip") else ""


def dhcp_view(nets, users, stas, devices):
    """Baux, réservations, adresses libres et conflits, par réseau."""
    seen, own = {}, {str(d.get("ip")): d.get("mac") for d in devices if d.get("mac")}
    for c in stas:
        if _ip(c.get("ip")):
            seen.setdefault(c["ip"], []).append(c["mac"])
    live = {c["mac"]: c for c in stas}
    fixed = {u["mac"]: _fixed(u) for u in users if u.get("mac") and _ip(_fixed(u))}
    names = {u.get("mac"): u.get("name") or u.get("hostname") or "" for u in users}
    out, clash = [], []
    for n in networks(nets):
        inside = lambda ip: _ip(ip) in n["net"]
        macs = [m for m, c in live.items() if _ip(c.get("ip")) and inside(c["ip"])]
        macs += [m for m, ip in fixed.items() if inside(ip) and m not in macs]
        rows = [{"mac": m, "name": live.get(m, {}).get("name") or names.get(m) or live.get(m, {}).get("hostname") or "", "ip": live.get(m, {}).get("ip") or "", "fixed": fixed.get(m, ""), "online": m in live} for m in macs]
        a, b = n["start"], n["stop"]
        pool = a and b and a <= b and n["on"]
        taken = set(seen) | set(fixed.values()) | set(own) | {str(n["gw"])}
        out.append({"id": n["id"], "name": n["name"], "subnet": str(n["net"]), "gw": str(n["gw"]), "vlan": n["vlan"], "on": n["on"], "start": str(a or ""), "stop": str(b or ""), "lease": n["lease"],
                    "size": int(b) - int(a) + 1 if pool else 0, "used": sum(a <= _ip(ip) <= b for ip in seen) if pool else 0, "fixed": sum(inside(ip) for ip in fixed.values()),
                    "left": int(b) - int(a) + 1 - sum(a <= _ip(ip) <= b for ip in taken if _ip(ip)) if pool else 0,
                    "free": list(itertools.islice((x for x in (str(ipaddress.IPv4Address(i)) for i in range(int(a), int(b) + 1)) if x not in taken), 12)) if pool else [],
                    "rows": sorted(rows, key=lambda r: int(_ip(r["ip"] or r["fixed"])))})
    gws = {n["gw"] for n in out}
    for ip in {*seen, *fixed.values()}:
        here, kept = seen.get(ip, []), [m for m, f in fixed.items() if f == ip]
        gear = {own[ip]} if ip in own else set()
        macs = sorted({*here, *kept} | gear)
        if ip in gws and not gear and macs:
            clash.append({"ip": ip, "macs": macs, "why": "gateway"})
        elif len(macs) > 1:
            clash.append({"ip": ip, "macs": macs, "why": "gear" if gear else "twice" if len(here) > 1 else "both" if len(kept) > 1 else "reserved"})
    return {"nets": out, "taken": sorted(x for x in {*seen, *fixed.values(), *own} if _ip(x)), "blocked": [{"mac": u["mac"], "name": names[u["mac"]]} for u in users if u.get("mac") and u.get("blocked")], "conflicts": sorted(clash, key=lambda c: int(_ip(c["ip"])))}


def _source(r, groups=()):
    """Qui peut entrer : vide si tout Internet, « ? » si la passerelle limite sans qu'on sache lire à quoi."""
    src, on = r.get("src") or "any", r.get("src_limiting_enabled")
    gid = next((r[k] for k in ("src_firewall_group_id", "src_firewallgroup_id") if r.get(k)), "")
    if on is False:
        return ""
    if r.get("src_limiting_type") == "firewall_group" or gid and src == "any":
        g = next((g for g in groups if g.get("_id") == gid), None)
        if not g:
            return "?"
        m = [str(x) for x in g.get("group_members") or []]
        return f"{g.get('name') or 'groupe'} ({', '.join(m) if len(m) <= 3 else len(m)})"
    return src if src != "any" else "?" if on else ""


def _rule(r, groups=()):
    return {"name": r.get("name") or "", "on": bool(r.get("enabled")), "proto": r.get("proto") or "", "port": str(r.get("dst_port") or ""), "to": r.get("fwd") or "", "to_port": str(r.get("fwd_port") or ""),
            "source": _source(r, groups), "idle": r["src"] if r.get("src_limiting_enabled") is False and r.get("src") not in (None, "", "any") else "", "wan": r.get("pfwd_interface") or "wan"}


def ports_view(rules, inbound, expires, groups=()):
    """Ouvertures, avec le trafic réellement vu par le pare-feu sur chacune (24 h)."""
    ends, out = {e["id"]: e for e in expires}, []
    for r in rules:
        d = _rule(r, groups)
        out_, in_ = (ports(r.get(k)) or [] for k in ("dst_port", "fwd_port"))
        mine = [x for x in inbound if not x["b"] and str(x["pr"]).lower() in d["proto"]]
        on = lambda x, span: any(a <= (x["p"] or 0) <= b for a, b in span)
        # Avant redirection, la passerelle note l'adresse publique et le port extérieur ; après, l'appareil et son port.
        # Une même connexion peut donner les deux lignes : ne compter que les premières quand elles existent.
        hits = [x for x in mine if x.get("redir") and on(x, out_)] or [x for x in mine if not x.get("redir") and x["dst"] == d["to"] and on(x, in_ or out_)]
        cc = {}
        for x in hits:
            cc[x["cc"]] = cc.get(x["cc"], 0) + x["n"]
        e = ends.get(r.get("_id"), {})
        out.append({"id": r.get("_id"), **d, "admin": _admin(d["to_port"] or d["port"]), "until": e.get("at", 0), "err": e.get("err", ""), "logged": bool(hits or r.get("log")), "hits": sum(x["n"] for x in hits), "ips": len({x["src"] for x in hits}),
                    "last": max((x["t"] for x in hits), default=0), "cc": [k for k in sorted(cc, key=lambda k: -cc[k]) if k][:6]})
    return out


EVENTS = ("firewall_default_policy", "security_detections", "triggers")      # ce que NetStat lit dans le journal : pare-feu et sécurité


def syslog(rows):
    """Réglage « journal vers un serveur » de la passerelle. `server` : adresse servie en ce moment, vide si rien ne part."""
    r = next((x for x in rows if x.get("key") == "rsyslogd"), None)
    if not r or not isinstance(r.get("_id"), str) or not isinstance(r.get("enabled"), bool) or not isinstance(r.get("ip", ""), str) or not isinstance(r.get("port", ""), (int, str)):
        raise Refus("unexpected")
    on = r["enabled"] and not r.get("this_controller") and r.get("ip")
    l = r.get("contents")
    return {"row": r, "server": f"{r['ip']}:{r.get('port') or 514}" if on else "", "events": l if isinstance(l, list) and all(isinstance(x, str) for x in l) else None}


class Actions(Rules):
    """`gate(force)` donne la passerelle (ou lève Refus), `vital()` les adresses à ne pas couper par mégarde."""
    KINDS = {"dhcp.set": "_dhcp_set", "dhcp.free": "_dhcp_free", "name": "_name", "note": "_note", "block": "_block", "unblock": "_block", "poe": "_poe", "port.open": "_open", "port.pause": "_switch", "port.resume": "_switch",
             "port.close": "_close", "port.restore": "_restore",
             "syslog.set": "_syslog", "syslog.restore": "_unsyslog",
             "rule.add": "_rule_add", "rule.close": "_rule_close", "rule.restore": "_rule_restore", "vpn": "_vpn"}

    def __init__(self, path, gate, vital=dict, clock=time.time, wait=1., geo=None):
        self.geo = geo or (lambda ip: "")
        self.path, self.gate, self.vital, self.clock, self.wait = path, gate, vital, clock, wait
        self.busy, self.m, self.plans, self.seq = threading.Lock(), threading.RLock(), {}, 0
        try:
            with open(path, encoding="utf8") as f:
                d = json.load(f)
            self.d = {"log": list(d["log"]), "expires": list(d["expires"])}
        except FileNotFoundError:
            self.d = {"log": [], "expires": []}
        except (ValueError, KeyError, TypeError):
            os.replace(path, path + ".illisible")          # gardé pour être relu à la main : il peut contenir des échéances
            self.d = {"log": [], "expires": []}
        for e in self.d["log"]:
            if e["state"] == "pending":
                e["state"], e["why"] = "unknown", "restart"

    def _save(self):
        with self.m:
            self.d["log"] = self.d["log"][-KEEP:]
            self.seq += 1
            tmp = self.path + ".tmp"
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf8") as f:
                json.dump(self.d, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)

    def _public(self, e):
        return {**{k: v for k, v in e.items() if k != "undo"}, "undo": bool(e.get("undo")) and e["state"] == "ok" and not e.get("undone")}

    def log(self):
        with self.m:
            return [self._public(e) for e in reversed(self.d["log"])]

    def expires(self):
        with self.m:
            return [{k: e.get(k) for k in ("id", "at", "err")} | {"name": e["rule"]["name"], "port": e["rule"]["dst_port"]} for e in self.d["expires"]]

    def pending(self):
        return len(self.d["expires"])

    # aperçu, validation, annulation

    def plan(self, kind, args, who):
        if not isinstance(kind, str) or kind not in self.KINDS or kind.endswith(".restore") or kind == "rule.close":       # ceux-là ne partent que d'une annulation
            raise Refus("kind")
        return self._plan(kind, args if isinstance(args, dict) else {}, who)

    def undo(self, i, who):
        with self.m:
            e = next((e for e in self.d["log"] if e["id"] == i), None)
        if not e or not self._public(e)["undo"]:
            raise Refus("undo")
        return self._plan(e["undo"]["kind"], e["undo"]["args"], who, i)

    def _plan(self, kind, args, who, undoes=""):
        p, tok, now = self._prepare(self.gate(), kind, args, who), secrets.token_urlsafe(24), self.clock()
        with self.m:
            self.plans = dict([(k, v) for k, v in self.plans.items() if v["end"] > now][-50:]) | {tok: {"kind": kind, "args": args, "who": who, "seen": self._seen(p), "end": now + FRESH, "undoes": undoes}}
        return {"token": tok, "kind": kind, **{k: p[k] for k in ("about", "before", "after", "warn", "strong")}}

    @staticmethod
    def _seen(p):
        return json.dumps([p["before"], p["after"], p["strong"]], sort_keys=True)

    def _prepare(self, g, kind, args, who):
        return {"warn": [], "strong": "", "undo": None, "bad": None, **getattr(self, self.KINDS[kind])(g, args, who, kind)}

    def do(self, token, word, who):
        with self.busy:
            with self.m:
                p = self.plans.get(token) if isinstance(token, str) else None
                if not p or p["end"] <= self.clock() or p["who"] != who:
                    raise Refus("stale")
            g = self.gate()
            q = self._prepare(g, p["kind"], p["args"], who)
            if self._seen(q) != p["seen"]:
                raise Refus("changed")
            if q["strong"] and not hmac.compare_digest(q["strong"].encode(), str(word or "").strip().encode()):
                raise Refus("word", "word")
            with self.m:
                self.plans.pop(token, None)
            e = self._run(g, p["kind"], q, who)
            if p["undoes"] and e["state"] == "ok":
                with self.m:
                    for o in self.d["log"]:
                        if o["id"] == p["undoes"]:
                            o["undone"] = True
                    self._save()
            return self._public(e)

    def _run(self, g, kind, q, who, auto=False):
        """Journal, écriture, relecture. Le succès n'est annoncé que s'il a été constaté."""
        e = {"id": secrets.token_hex(8), "at": self.clock(), "kind": kind, "who": who, "about": q["about"], "before": q["before"], "after": q["after"], "state": "pending", "why": "", "auto": auto, "undo": None}
        with self.m:
            self.d["log"].append(e)
            if q.get("expire"):
                self.d["expires"].append(q["expire"])
            self._save()
        why = refused = ""
        try:
            q["send"]()
        except Exception as x:
            why, refused = motif(x), isinstance(x, (HttpError, Refus))
        row = None
        for n in range(3 if not refused else 1):
            if n or not refused:
                time.sleep(self.wait if n else self.wait / 4)
            try:
                row = q["check"]()
            except Exception as x:
                why = why or motif(x)
                continue
            if row:
                break
        state = "ok" if row else "failed" if refused else "unknown" if why else "unseen"
        if row and q["bad"]:
            why = q["bad"](row)
            state = "failed" if why else state
        with self.m:
            x = q.get("expire")
            if x:
                if state == "ok":
                    x["id"] = row["_id"]
                elif state == "failed" and not why.endswith("-left"):
                    self.d["expires"].remove(x)
            if state == "ok" and q.get("ends"):
                self.d["expires"] = [y for y in self.d["expires"] if y["id"] != q["ends"]]
            e["state"], e["why"] = state, "" if state == "ok" else why
            if state == "ok" and q["undo"]:
                k, a = q["undo"]
                e["undo"] = {"kind": k, "args": {**a, **({"id": row["_id"]} if a.get("id") == "" else {})}}
            self._save()
        return e

    # journal de la passerelle

    @staticmethod
    def _logs(g, new, want):
        """Réécrit la section entière, relue à l'instant : seuls les champs de `new` changent."""
        full = {**want["row"], **new}
        ok = lambda r: all(sorted(r.get(k) or []) == sorted(v) if isinstance(v, list) else r.get(k) == v for k, v in new.items())
        return {"send": lambda: g.write("PUT", "rest/setting/rsyslogd/" + want["row"]["_id"], full), "check": lambda: next((r for r in g.read("get/setting") if r.get("key") == "rsyslogd" and ok(r)), None)}

    def _syslog(self, g, a, who, kind):
        ip, port = _ip(a.get("ip")) if isinstance(a.get("ip"), str) else None, a.get("port")
        if not ip or not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            raise Refus("ip", "ip")
        if type(port) is not int or not 0 < port < 65536:
            raise Refus("port", "port")
        s, to = syslog(g.read("get/setting")), f"{ip}:{port}"
        new = {"enabled": True, "ip": str(ip), "port": port, **({"this_controller": False} if "this_controller" in s["row"] else {}),
               **({"contents": s["events"] + [x for x in EVENTS if x not in s["events"]]} if s["events"] is not None else {})}
        if s["server"] == to and all(s["row"].get(k) == v for k, v in new.items()):
            raise Refus("same")
        other = s["server"] if s["server"] != to else ""
        show = lambda server, l: {"server": server, **({"events": len(l)} if l is not None else {})}
        return {"about": {"name": "", "ip": ""}, "before": show(s["server"], s["events"]), "after": show(to, new.get("contents")),
                "warn": ([["syslog-other", other]] if other else []) + ([["syslog-events", ""]] if s["events"] is None else []), "strong": s["row"]["ip"] if other else "",
                "undo": ("syslog.restore", {"raw": {k: s["row"].get(k) for k in new}}), **self._logs(g, new, s)}

    def _unsyslog(self, g, a, who, kind):
        s, raw = syslog(g.read("get/setting")), a["raw"]
        old = syslog([{**s["row"], **raw}])
        show = lambda x: {"server": x["server"], **({"events": len(x["events"])} if x["events"] is not None else {})}
        return {"about": {"name": "", "ip": ""}, "before": show(s), "after": show(old), "warn": [["syslog-stop", ""]], **self._logs(g, raw, s)}

    # adresses et noms

    @staticmethod
    def _user(g, a):
        mac = a.get("mac")
        if not isinstance(mac, str) or not MAC.fullmatch(mac.lower()):
            raise Refus("mac", "mac")
        return mac.lower(), next((u for u in g.read("rest/user") if u.get("mac") == mac.lower()), None)

    def _put(self, g, mac, u, body, ok, new=None):
        send = lambda: g.write("PUT", "rest/user/" + u["_id"], body) if u else g.write("POST", "rest/user", {"mac": mac, **body, **(new or {})})
        return {"send": send, "check": lambda: next((x for x in g.read("rest/user") if x.get("mac") == mac and ok(x)), None)}

    @staticmethod
    def _about(mac, u, sta):
        u, sta = u or {}, sta or {}
        return {"mac": mac, "name": u.get("name") or sta.get("name") or u.get("hostname") or sta.get("hostname") or mac, "ip": sta.get("ip") or ""}

    def _dhcp_set(self, g, a, who, kind):
        mac, u = self._user(g, a)
        ip = _ip(a.get("ip")) if isinstance(a.get("ip"), str) else None
        if not ip:
            raise Refus("ip", "ip")
        nets, users, stas = networks(g.read("rest/networkconf")), g.read("rest/user"), g.read("stat/sta")
        n = next((n for n in nets if ip in n["net"]), None)
        if not n or ip in (n["net"].network_address, n["net"].broadcast_address):
            raise Refus("net", "ip")
        if ip == n["gw"]:
            raise Refus("gateway", "ip")
        if not n["on"]:
            raise Refus("nodhcp", "ip")
        ip, old, sta = str(ip), _fixed(u or {}), next((c for c in stas if c.get("mac") == mac), None)
        if old == ip:
            raise Refus("same", "ip")
        named = lambda x: str(x.get("name") or x.get("hostname") or x.get("mac") or "")
        for motif_, l in (("reserved", [x for x in users if _fixed(x) == ip]), ("used", [c for c in stas + g.read("stat/device") if c.get("ip") == ip])):
            held = next((x for x in l if x.get("mac") != mac), None)
            if held:
                raise Refus(motif_, "ip", named(held))
        now, warn = _ip((sta or {}).get("ip")), []
        if now and now not in n["net"]:
            warn.append(["othernet", n["name"]])
        elif now and str(now) != ip:
            warn.append(["renew", str(now)])
        return {"about": self._about(mac, u, sta), "before": {"ip": old}, "after": {"ip": ip}, "warn": warn, "undo": ("dhcp.set", {"mac": mac, "ip": old}) if old else ("dhcp.free", {"mac": mac}),
                **self._put(g, mac, u, {"use_fixedip": True, "network_id": n["id"], "fixed_ip": ip}, lambda x: _fixed(x) == ip)}

    def _dhcp_free(self, g, a, who, kind):
        mac, u = self._user(g, a)
        old = _fixed(u or {})
        if not old:
            raise Refus("same")
        hosts = [r.get("name") or r.get("dst_port") for r in g.read("rest/portforward") if r.get("fwd") == old and r.get("enabled")]
        return {"about": self._about(mac, u, None), "before": {"ip": old}, "after": {"ip": ""}, "warn": [["forwarded", ", ".join(map(str, hosts))]] if hosts else [], "undo": ("dhcp.set", {"mac": mac, "ip": old}),
                **self._put(g, mac, u, {"use_fixedip": False}, lambda x: not _fixed(x))}

    def _name(self, g, a, who, kind):
        mac, u = self._user(g, a)
        new, old = a.get("name"), (u or {}).get("name") or ""
        if not isinstance(new, str) or len(new.strip()) > 64 or not new.isprintable():
            raise Refus("name", "name")
        new = new.strip()
        if new == old:
            raise Refus("same", "name")
        if any(d.get("mac") == mac for d in g.read("stat/device")):
            raise Refus("gateway")
        return {"about": self._about(mac, u, None), "before": {"name": old}, "after": {"name": new}, "undo": ("name", {"mac": mac, "name": old}), **self._put(g, mac, u, {"name": new}, lambda x: (x.get("name") or "") == new)}

    def _note(self, g, a, who, kind):
        mac, u = self._user(g, a)
        new, old = a.get("note"), (u or {}).get("note") or ""
        if not isinstance(new, str) or len(new.strip()) > 500 or any(ord(c) < 32 and c not in "\n\t" for c in new):
            raise Refus("note", "note")
        new = new.strip()
        if new == old:
            raise Refus("same", "note")
        if any(d.get("mac") == mac for d in g.read("stat/device")):
            raise Refus("gateway")
        return {"about": self._about(mac, u, None), "before": {"note": old}, "after": {"note": new}, "undo": ("note", {"mac": mac, "note": old}),
                **self._put(g, mac, u, {"note": new, "noted": bool(new)}, lambda x: (x.get("note") or "") == new)}

    def _block(self, g, a, who, kind):
        mac, u = self._user(g, a)
        want = kind == "block"
        if any(d.get("mac") == mac for d in g.read("stat/device")):
            raise Refus("gateway")
        if not u:
            raise Refus("unknown")
        if bool(u.get("blocked")) == want:
            raise Refus("same")
        sta, vital = next((c for c in g.read("stat/sta") if c.get("mac") == mac), None), self.vital()
        ip, warn = (sta or {}).get("ip") or _fixed(u), []
        if want and ip:
            warn = ([["self", ""]] if ip == who else []) + ([["vital", vital[ip]]] if ip in vital else [])
        return {"about": self._about(mac, u, sta), "before": {"blocked": not want}, "after": {"blocked": want}, "warn": warn, "strong": ip if warn else "", "undo": ("unblock" if want else "block", {"mac": mac}),
                "send": lambda: g.write("POST", "cmd/stamgr", {"cmd": "block-sta" if want else "unblock-sta", "mac": mac}),
                "check": lambda: next((x for x in g.read("rest/user") if x.get("mac") == mac and bool(x.get("blocked")) == want), None)}

    def _poe(self, g, a, who, kind):
        mac, idx, devs = str(a.get("mac")).lower(), a.get("port"), g.read("stat/device")
        dev = next((d for d in devs if d.get("mac") == mac), {})
        find = lambda d: next((p for p in d.get("port_table") or [] if p.get("port_idx") == idx), None)
        p, power = find(dev), lambda p: float((p or {}).get("poe_power") or 0)
        if type(idx) is not int or not p or not (p.get("port_poe") or power(p)):
            raise Refus("nopoe")
        up = dev.get("uplink") or {}
        if p.get("is_uplink") or idx in (up.get("port_idx"), up.get("num_port") if up.get("num_port") != len(dev["port_table"]) else None):
            raise Refus("uplink")
        fed = [d.get("name") or d["mac"] for d in devs if (d.get("uplink") or {}).get("uplink_mac") == mac and d["uplink"].get("uplink_remote_port") == idx]
        def off():
            q = find(next((d for d in g.read("stat/device") if d.get("mac") == mac), {}))
            return q if q and (power(q) == 0 and power(p) > 0 or p.get("up") and not q.get("up")) else None
        return {"about": {"mac": mac, "name": dev.get("name") or mac, "port": idx}, "before": {"power": round(power(p), 1)}, "after": {"cycle": True}, "warn": [["feeds", ", ".join(fed)]] if fed else [], "strong": str(idx) if fed else "",
                "send": lambda: g.cycle(mac, idx), "check": off}

    # ouvertures de ports

    def _risk(self, g, d, nets=None):
        """Avertissements d'une ouverture : le premier demande de retaper le numéro de port."""
        nets = networks(g.read("rest/networkconf")) if nets is None else nets
        strong = []
        if any(str(n["gw"]) == d["to"] for n in nets) or any(x.get("ip") == d["to"] for x in g.read("stat/device")):
            strong.append(["gateway", d["to"]])
        if _admin(d["to_port"] or d["port"]):
            strong.append(["admin", d["to_port"] or d["port"]])
        warn = strong + ([] if d["source"] else [["any", ""]])
        if not any(k == "gateway" for k, _ in strong) and not any(_fixed(u) == d["to"] for u in g.read("rest/user")):
            warn.append(["lease", d["to"]])
        return warn, d["port"] if strong else ""

    @staticmethod
    def _free(rules, d, but=None):
        mine = ports(d["port"]) or []
        for r in rules:
            o = _rule(r)
            if r.get("_id") != but and o["on"] and (o["wan"] == d["wan"] or "both" in (o["wan"], d["wan"])) and set(o["proto"].split("_")) & set(d["proto"].split("_")) \
                    and any(a <= y and x <= b for a, b in ports(o["port"]) or [] for x, y in mine):
                raise Refus("taken", "port")

    @staticmethod
    def _find(g, rule, i=""):
        rows = g.read("rest/portforward")
        return next((r for r in rows if r.get("_id") == i), None) if i else next((r for r in rows if all(r.get(k) == rule.get(k) for k in (*SAME, "name"))), None)

    def _open(self, g, a, who, kind):
        s = lambda k: a[k].strip() if isinstance(a.get(k), str) else ""
        name, port, to_port, src, mins = s("name"), s("port").replace(" ", ""), s("to_port").replace(" ", "") or s("port").replace(" ", ""), s("source"), a.get("minutes") or 0
        if not name or len(name) > 60 or not name.isprintable():
            raise Refus("name", "name")
        if a.get("proto") not in ("tcp", "udp", "tcp_udp"):
            raise Refus("proto", "proto")
        if a.get("wan", "wan") not in WANS:
            raise Refus("wan", "wan")
        x, y = ports(port), ports(to_port)
        if not x or len(x) > 1:
            raise Refus("port", "port")
        if not y or len(y) > 1 or y[0][1] - y[0][0] not in (0, x[0][1] - x[0][0]) or x[0][0] != x[0][1] and y[0][0] == y[0][1]:
            raise Refus("port", "to_port")
        if type(mins) is not int or not 0 <= mins <= 43200:
            raise Refus("minutes", "minutes")
        to, nets = _ip(s("to")), networks(g.read("rest/networkconf"))
        if not to:
            raise Refus("ip", "to")
        if not any(to in n["net"] and to not in (n["net"].network_address, n["net"].broadcast_address) for n in nets):
            raise Refus("net", "to")
        if src:
            try:
                n = ipaddress.IPv4Network(src)
            except ValueError:
                raise Refus("source", "source") from None
            if n.prefixlen < 8 or n.is_multicast or n.is_unspecified:
                raise Refus("source", "source")
            src = str(n) if "/" in src else str(n.network_address)
        rules = g.read("rest/portforward")
        if any(not NEED <= set(r) for r in rules):
            raise Refus("unexpected")
        body = {"name": name, "enabled": True, "pfwd_interface": a.get("wan", "wan"), "src": src or "any", "dst_port": port, "fwd": str(to), "fwd_port": to_port, "proto": a["proto"], "log": False}
        if src:
            body |= {"src_limiting_enabled": True, "src_limiting_type": "ip"}
        d = _rule(body)
        self._free(rules, d)
        warn, strong = self._risk(g, d, nets)

        def bad(row):
            if not src or row.get("src") == src and row.get("src_limiting_enabled"):
                return ""
            try:                                        # la limite demandée n'a pas été retenue : le port serait ouvert à tous
                g.write("DELETE", "rest/portforward/" + row["_id"])
                return "source-left" if self._find(g, body, row["_id"]) else "source"
            except Exception:
                return "source-left"
        return {"about": {"name": name, "port": port, "to": str(to)}, "before": {}, "after": {**d, "minutes": mins}, "warn": warn, "strong": strong, "undo": ("port.close", {"id": ""}), "bad": bad,
                "expire": {"id": "", "at": self.clock() + mins * 60, "rule": {k: body[k] for k in (*SAME, "name")}, "err": "", "next": 0} if mins else None,
                "send": lambda: g.write("POST", "rest/portforward", body), "check": lambda: self._find(g, body)}

    def _row(self, g, a):
        i = a.get("id")
        r = next((r for r in g.read("rest/portforward") if r.get("_id") == i), None) if isinstance(i, str) and re.fullmatch(r"[0-9a-f]{24}", i) else None
        if not r:
            raise Refus("unknown")
        d = _rule(r)
        return r, d, {"name": d["name"], "port": d["port"], "to": d["to"]}

    def _switch(self, g, a, who, kind):
        r, d, about = self._row(g, a)
        on = kind == "port.resume"
        if d["on"] == on:
            raise Refus("same")
        if on:
            self._free(g.read("rest/portforward"), d, r["_id"])
        warn, strong = self._risk(g, d) if on else ([], "")
        return {"about": about, "before": d, "after": {**d, "on": on}, "warn": warn, "strong": strong, "undo": ("port.pause" if on else "port.resume", {"id": r["_id"]}),
                "send": lambda: g.write("PUT", "rest/portforward/" + r["_id"], {**r, "enabled": on}), "check": lambda: next((x for x in g.read("rest/portforward") if x.get("_id") == r["_id"] and bool(x.get("enabled")) == on), None)}

    def _close(self, g, a, who, kind):
        r, d, about = self._row(g, a)
        with self.m:
            end = next((e["at"] for e in self.d["expires"] if e["id"] == r["_id"]), 0)
        return {"about": about, "before": d, "after": {}, "ends": r["_id"], "undo": ("port.restore", {"raw": {k: v for k, v in r.items() if k not in ("_id", "site_id")}, "until": end}),
                "send": lambda: g.write("DELETE", "rest/portforward/" + r["_id"]), "check": lambda: None if self._find(g, r, r["_id"]) else {"_id": r["_id"]}}

    def _restore(self, g, a, who, kind):
        raw, end = a["raw"], a["until"]
        if end and end <= self.clock():
            raise Refus("expired")
        d = _rule(raw)
        if d["on"]:
            self._free(g.read("rest/portforward"), d)
        warn, strong = self._risk(g, d) if d["on"] else ([], "")
        return {"about": {"name": d["name"], "port": d["port"], "to": d["to"]}, "before": {}, "after": d, "warn": warn, "strong": strong, "undo": ("port.close", {"id": ""}),
                "expire": {"id": "", "at": end, "rule": {k: raw.get(k) for k in (*SAME, "name")}, "err": "", "next": 0} if end else None,
                "send": lambda: g.write("POST", "rest/portforward", raw), "check": lambda: self._find(g, raw)}

    # fermetures automatiques

    def tick(self):
        """Ferme les ouvertures arrivées à échéance. Une règle modifiée ailleurs n'est plus la nôtre : on n'y touche pas."""
        now = self.clock()
        if not any(e["at"] <= now and e["next"] <= now for e in list(self.d["expires"])):
            return
        with self.busy:
            for x in [e for e in list(self.d["expires"]) if e["at"] <= now and e["next"] <= now]:
                try:
                    g, q, kind = self.gate(force=True), None, "rule.close" if x["rule"].get("policy") else "port.close"
                    if kind == "rule.close":
                        q, done = self._rule_end(g, x)
                    elif (row := self._find(g, x["rule"], x["id"])) and all(row.get(k) == x["rule"].get(k) for k in SAME):
                        q = self._close(g, {"id": row["_id"]}, "", "")
                    else:
                        done = "changed" if row else "gone"
                    if q:
                        e = self._run(g, kind, {**q, "undo": None, "bad": None}, "", True)
                        if e["state"] != "ok":
                            raise Refus(e["why"] or e["state"])
                        done = None
                except Exception as err:
                    with self.m:
                        x["err"], x["next"] = motif(err), now + 60
                        self._save()
                    continue
                with self.m:
                    self.d["expires"] = [y for y in self.d["expires"] if y is not x]
                    if done:
                        r = x["rule"]
                        self.d["log"].append({"id": secrets.token_hex(8), "at": now, "kind": kind, "who": "", "about": r["about"] if kind == "rule.close" else {"name": r["name"], "port": r["dst_port"], "to": r["fwd"]}, "before": {}, "after": {},
                                              "state": "ok" if done == "gone" else "failed", "why": done, "auto": True, "undo": None})
                    self._save()
