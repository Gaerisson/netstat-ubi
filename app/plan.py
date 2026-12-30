"""Plan d'adressage : range chaque appareil dans une plage nommée et dit s'il y est attendu."""
import ipaddress
import itertools

SHOW = 12        # adresses libres montrées par plage
WIDE = 4096      # une plage plus large n'est pas parcourue au-delà


def number(v):
    try:
        return int(ipaddress.IPv4Address(v))
    except ValueError:
        return None


def fault(ranges):
    """Première plage incohérente : (motif, id), sinon None. Une plage reste dans un même bloc /16, et deux plages ne se recouvrent pas."""
    l = []
    for k, r in ranges.items():
        a, b = number(r["from"]), number(r["to"])
        if not r["name"]:
            return "invalid", k
        if a is None or b is None or a > b or a >> 16 != b >> 16:
            return "reversed", k
        l.append((a, b, k))
    l.sort()
    return next((("overlap", y[2]) for x, y in itertools.pairwise(l) if y[0] <= x[1]), None)


def _room(n, r, taken):
    """Adresses libres d'une plage, sans celles qu'un appareil ne peut pas porter."""
    net = ipaddress.ip_network(n["subnet"])
    no = {int(net.network_address), int(net.broadcast_address), number(n["gw"])}
    a, b = max(number(r["from"]), int(net.network_address)), min(number(r["to"]), int(net.broadcast_address))
    return [str(ipaddress.IPv4Address(i)) for i in range(a, min(b, a + WIDE) + 1) if i not in no and i not in taken]


def _state(ip, mac, kind, ranges, ok):
    here = next((r for r in ranges if number(r["from"]) <= ip <= number(r["to"])), None)
    if kind in ("dns", "proxy") and not any(kind in r["types"] for r in ranges):
        kind = "server"  # sans plage à lui, un DNS ou un proxy se range avec les serveurs
    want = next((r for r in ranges if kind and kind in r["types"]), None)
    at = here["id"] if here else ""
    fits = here and (not here["types"] or kind in here["types"])
    if fits or (ok.get(mac) or {}).get("in") == (at or "-"):
        return {"st": "ok", "in": at, "to": "", "free": "", "hand": not fits}
    if want:
        return {"st": "out", "in": at, "to": want["id"], "free": next(iter(want["free"]), "")}
    return {"st": "ask", "in": at, "to": "", "free": ""}


def review(view, plan, types):
    """Vue DHCP complétée : plages et occupation par réseau, état de chaque appareil (None sans plage sur son réseau)."""
    out = []
    for n in view["nets"]:
        net = ipaddress.ip_network(n["subnet"])
        rows = [(r, number(r["fixed"] or r["ip"])) for r in n["rows"]]
        taken = {number(x) for x in view.get("taken", ())} | {number(x) for r in n["rows"] for x in (r["ip"], r["fixed"]) if x}
        ranges = []
        for k, r in plan["ranges"].items():
            if ipaddress.ip_address(r["from"]) in net:
                free, a, b = _room(n, r, taken), number(r["from"]), number(r["to"])
                ranges.append({"id": k, **{f: r[f] for f in ("name", "from", "to", "types")}, "size": b - a + 1, "left": len(free), "free": free[:SHOW], "dev": sum(ip is not None and a <= ip <= b for _, ip in rows)})
        ranges.sort(key=lambda r: number(r["from"]))
        out.append({**n, "ranges": ranges, "rows": [{**r, "plan": _state(ip, r["mac"], types.get(r["mac"], ""), ranges, plan["ok"]) if ranges and ip is not None else None} for r, ip in rows]})
    return {**view, "nets": out}
