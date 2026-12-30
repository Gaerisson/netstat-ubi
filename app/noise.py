"""Bruit d'Internet : reconnaît les essais ordinaires venus de l'extérieur, déjà arrêtés, et les résume en quelques chiffres."""
import ipaddress
from collections import Counter

COMMON = ("scan", "sweep", "ips")
HOME = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10")]


def forwarded(rules):
    """Ports ouverts exprès sur la passerelle, sous forme d'intervalles."""
    out = set()
    for r in rules:
        for p in str(r.get("dst_port") or "").split(",") if r.get("enabled") else ():
            a, _, b = p.strip().partition("-")
            if a.isdigit() and (b or a).isdigit():
                out.add((int(a), int(b or a)))
    return tuple(sorted(out))


def home(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in HOME)


def within(port, ranges):
    return any(a <= port <= b for a, b in ranges)


def calm(r, inside):
    """Vrai pour un essai venu d'Internet qui n'a rien obtenu ; `inside(ip)` : l'adresse est celle d'un appareil du réseau."""
    return r["kind"] in COMMON and r["sev"] == "info" and bool(r["src"]) and not inside(r["src"])


def block(ip):
    """Plage voisine : les adresses d'un même balayeur se suivent souvent."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return str(ipaddress.ip_network((a, 24 if a.version == 4 else 48), strict=False))


def digest(rows, hosts):
    ports, cc, nets, opened = Counter(), Counter(), Counter(), set()
    for src in {r["src"] for r in rows}:
        c, n = (hosts.get(src) or {}).get("cc"), block(src)
        cc.update([c] if c else ())
        nets.update([n] if n else ())
    for r in rows:
        d = r["data"]
        ports.update(d.get("ports") or ([d["port"]] if d.get("port") else ()))
        opened.update(d.get("open") or ())
    top = lambda c, n: [list(x) for x in sorted(c.items(), key=lambda x: (-x[1], str(x[0])))[:n]]
    return {"n": len(rows), "src": len({r["src"] for r in rows}), "tries": sum(r["n"] for r in rows), "last": max((r["last"] for r in rows), default=0),
            "open": sorted(opened)[:20], "ports": top(ports, 8), "cc": top(cc, 8), "nets": top(nets, 5)}
