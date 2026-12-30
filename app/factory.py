"""Familles d'appareils connues pour sortir d'usine avec un mot de passe commun à tout le modèle.

Aucun mot de passe ici, et aucun n'est essayé : c'est un pense-bête, pas la preuve d'une faille.
Une marque qui vend de tout n'est retenue que pour les types d'appareils concernés.
"""
import re

LAN = ("network", "router")
CAM = ("camera", "server", "nas", "")
FAMILIES = (
    ("Hikvision", r"hikvision|hangzhou hikvision|ezviz", CAM), ("Dahua", r"dahua|amcrest|lorex|imou", CAM), ("Foscam", r"foscam", CAM),
    ("Vivotek", r"vivotek", CAM), ("Axis", r"\baxis communications", CAM), ("Reolink", r"reolink", CAM), ("Uniview", r"uniview", CAM),
    ("D-Link", r"d-?link", ("network", "router", "camera")), ("Netgear", r"netgear", LAN), ("TP-Link", r"tp-?link", LAN), ("Zyxel", r"zyxel", LAN),
    ("Tenda", r"\btenda\b", LAN), ("MikroTik", r"mikrotik|routerboard", ("network", "router", "")), ("Netis", r"\bnetis\b", LAN),
    ("HP", r"\bhp\b|hewlett", ("printer",)), ("Epson", r"epson", ("printer",)), ("Canon", r"canon\b", ("printer",)),
    ("Brother", r"brother", ("printer",)), ("Kyocera", r"kyocera", ("printer", "")), ("Ricoh", r"ricoh", ("printer", "")),
    ("Xerox", r"xerox", ("printer", "")), ("Lexmark", r"lexmark", ("printer", "")),
    ("Grandstream", r"grandstream", ("voip", "network", "router", "")), ("Yealink", r"yealink", ("voip", "")), ("Snom", r"\bsnom\b", ("voip", "")),
    ("APC", r"american power conversion|\bapc\b", ("server", "network", "router", "plug", "")), ("Supermicro", r"super ?micro", ("server", "")),
)
_RE = [(n, re.compile(r, re.I), t) for n, r, t in FAMILIES]


def family(c):
    """Famille d'un appareil d'après ce que le réseau en dit ; jamais d'après le nom que tu lui as donné."""
    s = " ".join(str(c.get(k) or "") for k in ("model", "family", "brand", "oui"))
    return next((n for n, r, t in _RE if (c.get("type") or "") in t and r.search(s)), "")
