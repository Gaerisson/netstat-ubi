"""Lecture d'une ligne syslog du pare-feu UniFi. Fonction pure, sans état."""
import ipaddress
import json
import re
import time
from datetime import datetime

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



CEF = re.compile(r"CEF:0\|Ubiquiti\|[^|]*\|[^|]*\|[^|]*\|([^|]*)\|[^|]*\|(.*)$", re.S)
PAIR = re.compile(r"(\w+)=(.*?)(?=\s+\w+=|$)", re.S)


def threat(raw):
    """Menace annoncée par la passerelle elle-même (envoi « SIEM » au format CEF), None pour toute autre ligne."""
    m = CEF.search(raw)
    if not m or "threat" not in m[1].lower():
        return None
    f = dict(PAIR.findall(m[2]))
    src, dst = _ip(f.get("src")), _ip(f.get("dst"))
    if not src or not dst:
        return None
    return {"k": "ips", "src": src, "dst": dst, "p": _port(f.get("dpt")), "b": int("block" in (m[1] + f.get("act", "")).lower()),
            "name": (f.get("UNIFIipsSignature") or m[1]).strip()[:120]}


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


# --- événements reçus par l'API : JSON d'outils variés, noms de champs les plus répandus ---
NAMES = {
    "src": "src srcip src_ip source source_ip sourceip source.ip source.address client_ip id.orig_h",
    "sp": "sp spt sport srcport src_port source_port source.port id.orig_p",
    "dst": "dst dstip dst_ip dest dest_ip destip destination destination_ip destinationip destination.ip destination.address id.resp_h",
    "p": "p dpt dport dstport dst_port dest_port destport port destination_port destination.port id.resp_p",
    "pr": "pr proto protocol transport network.transport network.protocol",
    "act": "action act verdict disposition event.action alert.action blocked",
    "rule": "rule rule_name rulename rule.name policy policy_name",
    "t": "t time timestamp @timestamp ts date",
    "way": "direction way network.direction",
}
BLOCK = ("block", "den", "drop", "reject", "refus")
WAYS = {"in": "in", "inbound": "in", "ingress": "in", "out": "out", "outbound": "out", "egress": "out", "lan": "lan", "internal": "lan"}


def _flat(o, at="", depth=0):
    d = {}
    for k, v in o.items():
        k = at + str(k).lower()
        if isinstance(v, dict) and depth < 3:
            d |= _flat(v, k + ".", depth + 1)
        elif isinstance(v, (str, int, float)):
            d.setdefault(k, v)
    return d


def _time(v, recv):
    """Heure annoncée si elle est proche de la réception ; sinon celle de la réception, la seule sûre."""
    try:
        if isinstance(v, str):
            t = datetime.fromisoformat(v).timestamp()
        else:
            t = 0 if isinstance(v, bool) else v / 1000 if v > 1e11 else v
    except (ValueError, TypeError, OverflowError, OSError):
        return recv
    return t if abs(t - recv) <= 300 else recv


def _local(ip):
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_link_local


def event(o, recv):
    """Connexion ou alerte décrite en JSON, None si les deux adresses n'y sont pas."""
    if not isinstance(o, dict):
        return None
    f = _flat(o)
    v = {k: next((f[n] for n in l.split() if n in f), None) for k, l in NAMES.items()}
    src, dst = (_ip(v[k]) if isinstance(v[k], str) else None for k in ("src", "dst"))
    if not src or not dst:
        return None
    port = lambda x: _port(str(x)) if isinstance(x, (str, int)) else None
    act = v["act"]
    blocked = int(act is True or isinstance(act, str) and any(w in act.lower() for w in BLOCK))
    if isinstance(name := f.get("alert.signature"), str):
        return {"k": "ips", "src": src, "dst": dst, "p": port(v["p"]), "b": blocked, "name": name.strip()[:120]}
    way = WAYS.get(str(v["way"]).lower()) or ("lan" if _local(src) and _local(dst) else "out" if _local(src) else "in")
    text = lambda x, n: x.strip()[:n] if isinstance(x, str) else ""
    return {"t": int(_time(v["t"], recv) * 1000), "r": int(recv * 1000), "s": way, "b": blocked, "src": src, "sp": port(v["sp"]),
            "dst": dst, "p": port(v["p"]), "pr": text(v["pr"], 12).upper(), "rule": text(v["rule"], 120), "z": "API", "redir": 0, "w": ""}


def incoming(raw, recv):
    """Corps d'un envoi : objet, liste, un objet par ligne, ou lignes de journal. Rend ce qui est lisible et le nombre de refus."""
    try:
        text = raw.decode("utf8").strip()
    except UnicodeDecodeError:
        return [], 1
    if not text:
        return [], 0
    try:
        d = json.loads(text)
        d = d["events"] if isinstance(d, dict) and isinstance(d.get("events"), list) else d if isinstance(d, list) else [d]
    except (ValueError, RecursionError):
        d = [x for x in text.splitlines() if x.strip()]
    ok, bad = [], 0
    for x in d:
        if isinstance(x, str) and x.lstrip().startswith("{"):
            try:
                x = json.loads(x)
            except (ValueError, RecursionError):
                pass
        e = event(x, recv)
        if e is None:       # ligne de journal, seule ou transportée dans un champ « message »
            line = x if isinstance(x, str) else x.get("message") if isinstance(x, dict) else None
            if isinstance(line, str) and (parse(line, recv) or threat(line)):
                e = line.encode()
        if e is None:
            bad += 1
        else:
            ok.append(e)
    return ok, bad
