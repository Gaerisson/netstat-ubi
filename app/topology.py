"""Arbre du réseau : ce que disent UniFi et les commutateurs, puis les corrections de l'utilisateur, qui priment toujours."""

FOREIGN = 300       # appareils inconnus dessinés au plus, quand seul un commutateur renseigne


def near(a, b):
    """Deux adresses du même équipement : une passerelle numérote ses interfaces à la suite."""
    try:
        return a[:14] == b[:14] and abs(int(a[15:], 16) - int(b[15:], 16)) < 16
    except (ValueError, TypeError):
        return False


class Tree:
    def __init__(self, net, switches, conf):
        self.net, self.conf = net, conf
        self.n, self.links, self.ports, self.names = {}, [], {}, {}
        self.gw = (net.get("gateway") or {}).get("id") or ""
        self.fixed = conf.get("nodes") or {}
        self.sw = {}        # identifiant du nœud -> relevé SNMP

        self.top(switches)
        self.unifi()
        self.snmp(switches)
        self.clients()
        self.addresses()
        self.neighbours()
        for i, c in self.fixed.items():
            if c.get("added"):
                self.add(i, c["added"], c.get("name", ""), self.root(), how="none", sure=False, man=True)
        self.manual()
        self.shared()
        self.manual()       # les boîtiers déduits existent maintenant
        self.finish()

    def root(self):
        return self.gw or "net"

    def add(self, id, k, name, p="", port=None, how="unifi", sure=True, up=True, ports=None, **x):
        self.n[id] = {"id": id, "k": k, "name": name, "p": p, "port": port, "how": how, "sure": sure, "up": up, "link": x.pop("link", {}), **x}
        if ports:
            self.n[id]["ports"] = ports
            self.ports[id] = {q["i"]: q for q in ports}
        if name:
            self.names.setdefault(name, id)

    def put(self, id, p, port, how, sure):
        self.n[id].update(p=p, port=port, how=how, sure=sure)

    def above(self, id):
        """Ancêtres d'un nœud, lui compris."""
        seen = []
        while id and id in self.n and id not in seen:
            seen.append(id)
            id = self.n[id]["p"]
        return seen

    def top(self, switches):
        if not self.gw and not switches and not any(c.get("added") for c in self.fixed.values()):
            return
        self.add("net", "net", "Internet")
        g, first = self.net.get("gateway") or {}, "net"
        wans = [w for w in self.net.get("wans") or []]
        for w in wans:
            self.add("wan:" + w["id"], "wan", w.get("isp") or w["id"], "net", up=bool(w.get("up")))
        if self.gw:
            on = next((w for w in wans if w.get("active")), wans[0] if wans else None)
            if on:
                first = "wan:" + on["id"]
                self.links += [{"id": "wan:" + w["id"], "a": "wan:" + w["id"], "b": self.gw, "label": "", "how": "wan"} for w in wans if w is not on]
            self.add(self.gw, "gw", g.get("name") or g.get("model") or "", first, up=g.get("up", True) is not False, model=g.get("model", ""), ports=g.get("ports"))

    def unifi(self):
        devs = [("sw", d) for d in self.net.get("switches") or []] + [("ap", d) for d in self.net.get("aps") or []]
        for k, d in devs:
            self.add(d["id"], k, d.get("name") or d.get("model") or "", self.root(), how="none", sure=False, up=bool(d.get("up")), model=d.get("model", ""), ip=d.get("ip", ""), ports=d.get("ports"))
        for k, d in devs:
            u = d.get("uplink") or {}
            p = u.get("mac") if u.get("mac") in self.n else self.gw if near(u.get("mac"), self.gw) else self.names.get(u.get("name") or None)
            if p and d["id"] not in self.above(p):
                self.put(d["id"], p, u.get("port"), "unifi", True)
            self.n[d["id"]]["link"] = {"speed": u.get("speed"), "wifi": u.get("type") == "wireless", "sig": u.get("signal"), "down": d.get("down"), "upl": d.get("upl")}

    def snmp(self, switches):
        self.all = {c["id"]: c for c in self.net.get("clients") or [] if c.get("id")}
        for key, s in switches.items():
            r = s.get("net") or {}
            mac = r.get("mac") or ""
            c = next((c for c in self.all.values() if c["id"] == mac or c.get("ip") and c["ip"] == s.get("host")), None)
            id = c["id"] if c else mac if mac in self.n else "s:" + key
            if id not in self.n:
                p, port = self.attach(c) if c and c.get("on") is not False else (None, None)
                self.add(id, "sw", s.get("name") or r.get("name") or s.get("host", ""), p or self.root(), port, "unifi" if p else "none", bool(p), model=r.get("descr", "")[:80])
            self.n[id].update(up=bool(r), err=s.get("error", ""), brand=r.get("brand", ""), ip=s.get("host", ""))
            if r.get("ports"):
                self.n[id]["ports"] = r["ports"]
                self.ports[id] = {q["i"]: q for q in r["ports"]}
            self.sw[id] = r

    def attach(self, c):
        """Où UniFi voit un client : (parent, port), ou (None, None)."""
        via = c.get("via")
        p = via if via in self.n else self.gw if near(via, self.gw) else self.names.get((c.get("sw") if c.get("wired") else c.get("ap")) or None)
        return p, c.get("port") if p else None

    def clients(self):
        for c in self.all.values():
            if c["id"] in self.n:
                continue
            off = c.get("on") is False
            if off and not (self.fixed.get(c["id"]) or {}).get("parent"):
                continue
            p, port = (None, None) if off else self.attach(c)
            self.add(c["id"], "dev", c.get("name") or c.get("ip") or c["id"], p or self.root(), port, "unifi" if p else "none", bool(p), up=not off,
                     link={"speed": c.get("link"), "wifi": c.get("wired") is False, "net": c.get("net") or "", "vlan": c.get("vlan"), "sig": c.get("sig"), "band": c.get("band") or None})
        if not self.gw:
            seen = [x for r in self.sw.values() for x in r.get("fdb") or {} if x not in self.n and not any(x == o.get("mac") for o in self.sw.values())]
            for x in list(dict.fromkeys(seen))[:FOREIGN]:
                self.add(x, "dev", x, self.root(), how="none", sure=False)

    def mine(self, mac):
        """Adresse de la passerelle, ou d'une de ses interfaces."""
        return bool(self.gw) and (mac == self.gw or mac not in self.n and near(mac, self.gw))

    def upstream(self, id, r):
        """Port par lequel un commutateur rejoint la passerelle."""
        mine, votes = self.n[id]["port"], {}
        for x, port in (r.get("fdb") or {}).items():
            c = self.all.get(x) or {}
            v = 1000 if self.mine(x) else c.get("wired") and mine is not None and self.n[id]["p"] == self.gw and c.get("via") == self.gw and c.get("port") not in (None, mine)
            if v:
                votes[port] = votes.get(port, 0) + v
        for x in r.get("neigh") or []:
            if self.mine(x.get("mac")):
                votes[x["port"]] = votes.get(x["port"], 0) + 1000
        return max(votes, key=lambda k: votes[k]) if votes else None

    def addresses(self):
        """Tables d'adresses : chaque appareil va sur le port où il est vu avec le moins de voisins."""
        self.up = {i: self.upstream(i, r) for i, r in self.sw.items()}
        load, seen = {}, {}
        own = {r.get("mac"): i for i, r in self.sw.items() if r.get("mac")}
        for i, r in self.sw.items():
            for x, port in (r.get("fdb") or {}).items():
                x = own.get(x, x)
                load[i, port] = load.get((i, port), 0) + 1
                if port != self.up[i] and x in self.n and x != i:
                    seen.setdefault(x, []).append((i, port))
        for x, at in seen.items():
            node = self.n[x]
            if node["k"] in ("net", "wan", "gw") or node["link"].get("wifi"):
                continue
            i, port = min(at, key=lambda a: load[a])
            p = node["p"]
            if p != self.gw and p != i and (i, port) in seen.get(p, ()):    # déjà précisé par l'équipement UniFi situé derrière ce port
                continue
            if x not in self.above(i):
                self.put(x, i, port, "fdb", False)

    def neighbours(self):
        """Voisins annoncés par les équipements eux-mêmes (LLDP) : certains."""
        for i, r in self.sw.items():
            for v in r.get("neigh") or []:
                x = next((o for o in (v.get("mac"), self.names.get(v.get("name") or None), next((k for k, s in self.sw.items() if v.get("mac") and s.get("mac") == v["mac"]), None)) if o in self.n), None)
                if not x and near(v.get("mac"), self.gw):
                    x = self.gw
                if v["port"] == self.up[i]:
                    if x and x != i and i not in self.above(x):
                        self.put(i, x, self.n[i]["port"] if x == self.n[i]["p"] else None, "lldp", True)
                elif not x and (v.get("mac") or v.get("name")):
                    self.add(v.get("mac") or f"l:{i}:{v['port']}", "dev", v.get("name") or v["mac"], i, v["port"], "lldp")
                elif x and x != i and x not in self.above(i):
                    self.put(x, i, v["port"], "lldp", True)

    def manual(self):
        for i, c in self.fixed.items():
            p = c.get("parent")
            if p and i in self.n and p in self.n and self.n[i]["k"] not in ("net", "wan", "gw") and i not in self.above(p):
                self.put(i, p, c.get("port"), "manual", True)

    def shared(self):
        """Plusieurs appareils câblés sur un même port : il y a un boîtier entre eux."""
        at = {}
        for x in self.n.values():
            if x["port"] is not None and x["k"] not in ("net", "wan", "gw") and not x["link"].get("wifi") and x["p"] in self.n:
                at.setdefault((x["p"], x["port"]), []).append(x)
        for (p, port), l in at.items():
            g = f"d:{p}:{port}"
            if len(l) < 2 and g not in self.fixed:
                continue
            sw = [x for x in l if x["k"] == "sw"]
            to = sw[0]["id"] if len(sw) == 1 and g not in self.fixed else g
            if to == g:
                self.add(g, "guess", "", p, port, "port", False)
            for x in l:
                if x["id"] != to and x["how"] != "manual":
                    self.put(x["id"], to, None, "port", to == g and x["how"] == "unifi")

    def finish(self):
        for i, x in self.n.items():
            c = self.fixed.get(i) or {}
            for k in ("name", "icon", "group"):
                if c.get(k):
                    x[k] = c[k]
            if c.get("hidden"):
                x["hidden"] = True
            if c.get("x") is not None and c.get("y") is not None:
                x.update(x=c["x"], y=c["y"])
            if c:
                x["edited"] = True
            q = self.ports.get(x["p"], {}).get(x["port"])
            if q:
                x["link"] = {**x["link"], "speed": q.get("speed") or x["link"].get("speed"), "poe": q.get("poe"), "err": q.get("errors"),
                             **({"down": q.get("down"), "upl": q.get("upl")} if x["k"] != "dev" and x["link"].get("down") is None else {})}
            elif not x["link"].get("speed"):        # port d'en face inconnu : la vitesse se lit aussi sur le port de l'équipement
                own = self.ports.get(i, {}).get(self.up.get(i))
                if own and own.get("speed"):
                    x["link"] = {**x["link"], "speed": own["speed"]}
        self.links += [{"id": i, "a": l["a"], "b": l["b"], "label": l.get("label", ""), "how": "manual"} for i, l in (self.conf.get("links") or {}).items()
                       if l.get("a") in self.n and l.get("b") in self.n and l["a"] != l["b"]]


def build(net, switches=None, conf=None):
    t = Tree(net or {}, switches or {}, conf or {})
    return {"nodes": list(t.n.values()), "links": t.links}
