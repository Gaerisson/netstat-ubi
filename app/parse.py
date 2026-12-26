"""Lecture d'une ligne syslog du pare-feu UniFi. Fonction pure, sans état."""
import ipaddress
import re
import time

LINE = re.compile(r'^<\d{1,3}>(\w{3})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) .*?\[([A-Z0-9_-]{3,64})\]\s*DESCR="(.*?)" (IN=.*)$', re.S)
RULE = re.compile(r"^([A-Z0-9]+)_([A-Z0-9_]+)-([ADR])-\d+$")
FIELD = re.compile(r"\b([A-Z]+)=(\S*)")
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def _when(mon, day, h, m, s, recv):
    # Le syslog ne porte pas l'année : on prend celle de la réception, ou la précédente si la date tombe dans le futur.
    year = time.localtime(recv).tm_year
    t = time.mktime((year, MONTHS[mon], int(day), int(h), int(m), int(s), 0, 0, -1))
    if t > recv + 86400:
        t = time.mktime((year - 1, MONTHS[mon], int(day), int(h), int(m), int(s), 0, 0, -1))
    return t


def _ip(v):
    try:
        return str(ipaddress.ip_address(v or ""))
    except ValueError:
        return None


def _port(v):
    return int(v) if v and v.isascii() and v.isdigit() and int(v) < 65536 else None


def parse(raw, recv):
    """Événement (dict), "ignore" pour une ligne sans verdict, None si la ligne n'est pas reconnue."""
    m = LINE.match(raw)
    if not m or m[1] not in MONTHS:
        return None
    tag, rule, rest = m[6], m[7], m[8]
    if tag.startswith("POSTROUTING-"):
        return "ignore"
    f = {}
    for k, v in FIELD.findall(rest):
        f.setdefault(k, v)
    src, dst = _ip(f.get("SRC")), _ip(f.get("DST"))
    if not src or not dst:
        return None
    redir = 0
    if tag.startswith("PREROUTING-DNAT-"):
        redir, blocked = 1, 0
        way = "lan" if f.get("IN", "").startswith("br") else "in"
        rule = rule.removeprefix("PortForward DNAT [").removesuffix("]")
        zone = "DNAT"
    else:
        z = RULE.match(tag)
        if not z:
            return None
        blocked = int(z[3] != "A")
        way = "in" if z[1] == "WAN" else "out" if z[2] == "WAN" else "lan"
        zone = f"{z[1]}>{z[2]}"
    try:
        t = _when(*m.group(1, 2, 3, 4, 5), recv)
    except (ValueError, OverflowError):
        return None
    return {"t": int(t * 1000), "r": int(recv * 1000), "s": way, "b": blocked, "src": src, "sp": _port(f.get("SPT")),
            "dst": dst, "p": _port(f.get("DPT")), "pr": f.get("PROTO", "")[:12], "rule": rule.strip()[:120],
            "z": zone, "redir": redir,
            "w": f.get("OUT", "")[:16] if way == "out" else f.get("IN", "")[:16] if way == "in" else ""}
