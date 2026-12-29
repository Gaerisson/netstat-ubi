"""Bilan de sécurité : ce que les données déjà reçues disent du réseau. Aucune connexion n'est ouverte ici.

Un constat : nature « k », gravité « sev » (info, warn, bad) et de quoi le retrouver. Les textes sont dans l'interface.
"""
ORDER = {"bad": 0, "warn": 1, "info": 2}
COST = {"bad": 20, "warn": 7, "info": 1}
KIND = {"3clear": ("clear", "bad"), "2clear": ("clear", "warn"), "3share": ("share", "bad"), "3admin": ("admin", "bad"), "2remote": ("remote", "warn")}
CERT = 14       # jours restants sous lesquels un certificat aurait déjà dû être renouvelé


def findings(f):
    l = []
    add = lambda k, sev, **more: l.append({"k": k, "sev": sev, **more})
    if not f["firewall"]:
        add("nolog", "warn", heard=f["heard"])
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
    return sorted(l, key=lambda x: ORDER[x["sev"]])


def score(l, f):
    """Note sur 100 ; aucune tant que le pare-feu n'envoie rien : elle serait bonne faute de données."""
    return max(0, 100 - sum(COST[x["sev"]] for x in l)) if f["firewall"] else None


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
