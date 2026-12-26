"""Filtre des paquets et des conversations : ip:, port:, proto:, app:, sni:, is:, texte libre, « - » pour exclure."""
import re
from ipaddress import ip_address, ip_network

from ..apps import APPS, app_of
from .flows import AGAIN, RESET

KEYS = ("ip", "port", "proto", "app", "sni", "name", "is")
TERM = re.compile(r'(-?)(?:(\w+):)?("[^"]*"|\S+)')
IS = {"retrans": AGAIN, "rst": RESET}


def place(v):
    """Test d'une adresse : exacte, réseau, ou début d'adresse."""
    try:
        if "/" in v:
            n = ip_network(v, False)
            return lambda x: bool(x) and ":" not in x[:3] and inside(x, n)
        one = str(ip_address(v))
        return lambda x: x == one
    except ValueError:
        return lambda x: x.startswith(v)


def inside(x, n):
    try:
        return ip_address(x) in n
    except ValueError:
        return False


class Filter:
    def __init__(self, text="", label=None):
        self.terms, self.bits, self.label = [], [], label or (lambda ip: "")
        for no, k, v in TERM.findall(text[:500])[:20]:
            v = v.strip('"').lower()
            if k and k.lower() not in KEYS:
                k, v = "", f"{k.lower()}:{v}"
            k = k.lower()
            if not v:
                continue
            if k == "is":
                self.bits.append((not no, IS.get(v)))
            else:
                self.terms.append((not no, k, place(v) if k == "ip" else v))

    def flow(self, book, f, whole=False):
        """Vrai si la conversation convient ; whole : les termes is: comptent aussi, sur l'ensemble de l'échange."""
        if whole and not all(yes == bool({AGAIN: f.lost, RESET: f.rst}.get(bit)) for yes, bit in self.bits):
            return False
        return all(yes == self.one(book, f, k, v) for yes, k, v in self.terms)

    def one(self, book, f, k, v):
        if k == "ip":
            return v(f.a) or v(f.b)
        if k == "port":
            return v in (str(f.sp), str(f.dp))
        if k == "proto":
            return v in (f.proto, f.l4)
        name = book.called(f).lower()
        if k in ("sni", "name"):
            return v in name
        app = app_of(name)
        title = str(APPS[app][0]).lower() if app else ""
        if k == "app":
            return bool(app) and (v == app or v in title)
        return any(v in x for x in (f.a, f.b, name, f.proto, title, self.label(f.a).lower(), self.label(f.b).lower()))

    def packet(self, flags):
        return all(yes == bool(bit and flags & bit) for yes, bit in self.bits)
