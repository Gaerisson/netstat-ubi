"""Bilan de sécurité : ce que les données déjà reçues disent du réseau. Aucune connexion n'est ouverte ici.

Un constat : nature « k », gravité « sev » (info, warn, bad) et de quoi le retrouver. Les textes sont dans l'interface.
"""
from . import factory
from .modules.checks import DATA, PORTS, REMOTE, TELNET

ORDER = {"bad": 0, "warn": 1, "info": 2}
COST = {"bad": 20, "warn": 7, "info": 1}
KIND = {"3clear": ("clear", "bad"), "2clear": ("clear", "warn"), "3share": ("share", "bad"), "3admin": ("admin", "bad"), "2remote": ("remote", "warn")}
CERT = 14       # jours restants sous lesquels un certificat aurait déjà dû être renouvelé
DAY = 86400
WEEK = 7 * DAY
STALE = WEEK + DAY // 2        # un passage par semaine, plus le temps de le finir
WORSE = 4       # le deuxième appareil dans le même cas pèse quatre fois moins que le premier
LOCAL = {"telnet", "web", "tls", "late", "desk", "base", "newport", "factory"}
STATE = {"nolog", "wait", "threat"}     # se règlent ailleurs : ni acceptés, ni comptés dans le délai de correction
PC = {"laptop", "desktop", "nas", "server", "dns", "proxy", "vm", "hypervisor"}
THING = {"iot", "camera", "light", "plug", "appliance", "vacuum", "hub"}


def findings(f):
    l = []
    add = lambda k, sev, **more: l.append({"k": k, "sev": sev, **more})
    if not f["firewall"]:
        add("wait", "info") if f.get("wait") else add("nolog", "warn", heard=f["heard"])
    for sev in ("bad", "warn"):
        if f["threats"].get(sev):
            add("threat", sev, n=f["threats"][sev])
    for r in f["exposed"]:
        if r["x"] in KIND:
            k, sev = KIND[r["x"]]
            # Depuis Internet, l'appareil à protéger est celui qui reçoit.
            add(k, sev, ip=r["dst" if k == "admin" else "src"], peer=r["src" if k == "admin" else "dst"], p=r["p"], n=r["n"], t=r["t"])
    if f["write"] and not f["code"]:
        add("nocode", "warn")
    if f["plain"]:
        add("plain", "warn", names=f["plain"])
    for c in f["certs"]:
        if c["days"] < min(CERT, (c.get("life") or 1e9) / 4):
            add("cert", "bad" if c["days"] < 0 else "warn", name=c["name"], days=c["days"])
    if f["opened"]:
        add("open", "info", ports=[r["p"] for r in f["opened"]], n=sum(r["n"] for r in f["opened"]))
    if f["community"]:
        add("community", "info", names=f["community"])
    if f["updates"]:
        add("update", "info", names=f["updates"])
    if f.get("upnp"):
        add("upnp", "warn", **f["upnp"])
    return sorted(l + f.get("local", []), key=lambda x: ORDER[x["sev"]])


def key(x):
    """Identité d'un constat d'un passage à l'autre. Une liste en fait partie : un élément de plus est un autre constat."""
    who = x.get("id") or x.get("name") or ",".join(sorted(x.get("names") or [])) or x.get("ip") or ""
    return f"{x['k']}:{who}:{x.get('p') or ','.join(map(str, sorted(x.get('ports') or [])))}"


def accept(l, stored):
    """Pose la clé de chaque constat et l'acceptation retenue, sauf si le constat s'est aggravé depuis."""
    for x in l:
        x["key"] = key(x)
        s = stored.get(x["key"])
        if s and s["ok"] and ORDER[x["sev"]] >= ORDER[s["sev"]]:
            x["ok"] = {"t": s["ok"], "why": s["why"]}
    return l


def score(l, f):
    """Note sur 100 ; aucune tant que le pare-feu n'envoie rien : elle serait bonne faute de données."""
    if not f["firewall"]:
        return None
    seen, n = set(), 100
    for x in sorted(l, key=lambda x: ORDER[x["sev"]]):
        if not x.get("ok"):
            n -= COST[x["sev"]] // WORSE if x["k"] in seen else COST[x["sev"]]
            if x["k"] in LOCAL:
                seen.add(x["k"])
    return max(0, n)


def merge(old, new, now):
    """Dernier état connu d'un appareil. Endormi ou à moitié répondu : ce qu'on savait reste, marqué comme non vérifié."""
    old = old or {}
    if not new or not new["up"]:
        return {**old, "up": False, "tried": now}
    now, fail = int(now), list(new["fail"])
    wide, was = bool(new.get("wide")), bool(old.get("wide"))
    asked = lambda p: wide or int(p) in PORTS
    opened = set(new["open"]) | ({p for p in old.get("open", []) if asked(p)} if "ports" in fail else set())
    keep = lambda k, step: {**({p: v for p, v in old.get(k, {}).items() if int(p) in opened} if step in fail else {}),
                            **{str(p): v for p, v in new[k].items()}}
    ports = {p: list(v) for p, v in old.get("ports", {}).items() if asked(p)}       # port : [vu ouvert depuis, fermé depuis ou 0]
    for p in map(str, sorted(opened)):
        # Un port qu'on n'avait jamais regardé n'est pas « nouveau » : il était peut-être ouvert depuis toujours.
        ports[p] = [ports[p][0] if p in ports else now if was or int(p) in PORTS else old.get("first", now), 0]
    for p, v in list(ports.items()):
        if int(p) not in opened:
            v[1] = v[1] or now
            if now - v[1] > WEEK:
                del ports[p]
    web = "web" in fail
    return {"up": True, "tried": now, "seen": now, "first": old.get("first", now), "open": sorted(opened), "wide": wide, "fail": fail, "ports": ports,
            "login": sorted(set(new["login"]) | ({p for p in old.get("login", []) if p in opened} if web else set())),
            "secure": new["secure"] or (web and old.get("secure", False)), "old": keep("old", "tls"), "expired": keep("expired", "cert")}


def fresh(d, now):
    """Ports ouverts apparus depuis moins d'une semaine ; au premier contrôle, rien n'est nouveau."""
    return [p for p in d.get("open", []) if d["first"] < d["ports"][str(p)][0] > now - WEEK]


def local(checks, clients, now):
    """Constats tirés du dernier contrôle de chaque appareil. Passé une semaine sans réponse, on n'affirme plus rien."""
    l = []
    for c in clients:
        d = checks.get(c["id"]) or {}
        if not d.get("seen") or now - d["seen"] > STALE:
            continue
        add = lambda k, sev, **more: l.append({"k": k, "sev": sev, "id": c["id"], "ip": c["ip"], "name": c["name"], "t": d["seen"],
                                               "stale": not d["up"] or bool(d["fail"]), **more})
        for p in d["open"]:
            if p in TELNET:
                add("telnet", "bad", p=p)
            elif p in DATA:
                add("base", "bad", p=p, what=DATA[p])
            elif p in REMOTE:
                add("desk", "warn", p=p)
        if not d["secure"]:
            for p in d["login"]:
                add("web", "warn", p=p)
        for p, v in d["old"].items():
            add("tls", "warn", p=int(p), vers=v)
        for p, n in d["expired"].items():
            add("late", "warn", p=int(p), days=n)
        if new := fresh(d, now):
            add("newport", "warn", ports=new)
    return l


def mixed(clients):
    """Réseaux où des ordinateurs côtoient des objets connectés."""
    nets = {}
    for c in clients:
        if c.get("on"):
            n = nets.setdefault(c.get("net") or "", [0, 0])
            n[0] += c.get("type") in PC
            n[1] += c.get("type") in THING
    return [{"k": "mix", "sev": "info", "name": k, "n": v[1]} for k, v in sorted(nets.items()) if k and all(v)]


def shipped(clients):
    """Appareils d'une famille livrée avec un mot de passe commun : une question à se poser, pas une faille constatée."""
    return [{"k": "factory", "sev": "warn", "id": c["id"], "ip": c["ip"], "name": c["name"], "what": n} for c in clients if (n := factory.family(c))]


def doors(rows, geo, firewall):
    """Entrées sur 24 h. Une trace de redirection est écrite avant la décision du pare-feu : ce n'est pas une connexion acceptée."""
    seen, by = {"passed": 0, "blocked": 0, "traces": 0}, {0: {}, 1: {}}
    for r in rows:
        b = int(bool(r["b"]))
        if r["redir"] and not b:
            seen["traces"] += r["n"]
            continue
        seen["blocked" if b else "passed"] += r["n"]
        if r["cc"]:
            by[b][r["cc"]] = by[b].get(r["cc"], 0) + r["n"]
    limit = geo and geo["on"] and geo["in"]
    top = lambda d: sorted(([c, n] for c, n in d.items()), key=lambda x: (-x[1], x[0]))
    log = ("none" if not firewall else "both" if seen["passed"] and seen["blocked"] else "passed" if seen["passed"]
           else "blocked" if seen["blocked"] else "traces" if seen["traces"] else "empty")
    return {**seen, "log": log, "abroad": [x for x in top(by[0]) if limit and (x[0] in geo["countries"]) != geo["allow"]], "knocking": top(by[1])}
