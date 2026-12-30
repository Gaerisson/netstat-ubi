"""Regroupe les alertes en incidents : le même souci qui revient n'en fait qu'un, et ce qui tombe avec la connexion s'y range."""

GAP, NEAR, RUNS = 6 * 3600_000, 120_000, 50
SEV = ("info", "warn", "bad")
# Une panne du réseau explique souvent ce qui s'ouvre pendant qu'elle dure ; dit « en même temps », jamais « à cause de ».
CAUSES = {"wan_down": {"mon_down", "wan_lat", "wan_switch", "source", "outage", "silent"}, "ap_down": {"mon_down"}}


def _cause(row, causes, now):
    for kind, follow in CAUSES.items():
        if row["kind"] in follow:
            for c in causes[kind]:
                if c["t"] - NEAR <= row["t"] <= (c["end"] or now) + NEAR:
                    return c
    return None


def bundle(rows, now, mute):
    """`rows` : alertes en millisecondes ; `mute` : (genre, appareil) -> fin de la veille en secondes."""
    rows = sorted(rows, key=lambda r: (r["t"], r["i"]))
    causes = {k: [r for r in rows if r["kind"] == k] for k in CAUSES}
    groups, last, home, late = [], {}, {}, []
    for r in rows:
        c = _cause(r, causes, now)
        if c:
            late.append((r, c["i"]))
            continue
        key = r["kind"], r["dev"]
        g = last.get(key)
        if not g or r["t"] - (g["runs"][-1]["end"] or now) > GAP:
            g = last[key] = {"runs": [], "with": []}
            groups.append(g)
        g["runs"].append(r)
        home[r["i"]] = g
    for r, i in late:
        home[i]["with"].append(r)
    out = []
    for g in groups:
        top, every = g["runs"][-1], g["runs"] + g["with"]
        ends = [r["end"] for r in every]
        until = mute.get((top["kind"], top["dev"]), 0) * 1000
        side = {(r["kind"], r["dev"]): r for r in g["with"]}
        out.append({"i": top["i"], "kind": top["kind"], "dev": top["dev"], "data": top["data"], "sev": max((r["sev"] for r in every), key=SEV.index),
                    "t": min(r["t"] for r in every), "last": top["t"], "end": None if None in ends else max(ends), "n": len(g["runs"]),
                    "runs": [{"t": r["t"], "end": r["end"]} for r in reversed(g["runs"][-RUNS:])],
                    "with": [{k: r[k] for k in ("kind", "dev", "data", "sev", "t", "end")} for r in side.values()],
                    "ids": sorted((r["i"] for r in every), reverse=True), "ack": all(r["ack"] for r in every), "until": int(until) if until > now else 0})
    return sorted(out, key=lambda x: (x["end"] is None, SEV.index(x["sev"]) if x["end"] is None else 0, x["last"]), reverse=True)
