"""Switchs « Plus » et « Easy Smart » sans SNMP : lecture seule de leur page web.

Formats Netgear d'après py-netgear-plus (Apache 2.0) ; faits de protocole TP-Link d'après la documentation de tplink-tool."""
import hashlib, re, time
from html.parser import HTMLParser
from itertools import zip_longest
from urllib.parse import quote, urlencode
from app.net import HttpError, Motif
from app.sources import Poller

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
SPEED = re.compile(r"\s*(\d+(?:\.\d+)?)\s*([MG])", re.I)
NETGEAR = re.compile(r"\b(?:J?GS|XS|MS)\d{3}\w*")


class Expired(Exception):
    """Le switch a rendu sa page de connexion, ou une page vide, à la place de la page attendue."""


class Page(HTMLParser):
    """Lignes de tableau, blocs <li> et champs d'une page, même quand les balises ne sont pas refermées."""
    def __init__(self, html):
        super().__init__()
        self.rows, self.items, self.ids, self.named, self.title = [], [], {}, {}, ""
        self.row = self.cell = self.item = None
        self.head = False
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        kinds = a.get("class", "").split()
        if tag == "title":
            self.head = True
        elif tag == "tr":
            self.row, self.cell = {"port": "portID" in kinds, "cells": [], "inputs": []}, None
            self.rows.append(self.row)
        elif tag == "td" and self.row:
            self.cell = {"text": "", "sel": a.get("sel", ""), "value": ""}
            self.row["cells"].append(self.cell)
        elif tag == "li":
            self.item = {"card": "list_item" in kinds, "text": "", "inputs": []}
            self.items.append(self.item)
        elif tag == "input":
            if a.get("id"):
                self.ids.setdefault(a["id"], a.get("value", ""))
            if a.get("name"):
                self.named.setdefault(a["name"], a.get("value", ""))
            for box in (self.row, self.item):
                if box:
                    box["inputs"].append(a)
            if self.cell and a.get("type") != "checkbox":
                self.cell["value"] = self.cell["value"] or a.get("value", "")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "title":
            self.head = False
        elif tag == "td":
            self.cell = None
        elif tag == "table":
            self.row = self.cell = None

    def handle_data(self, data):
        if self.head:
            self.title += data
        if self.cell:
            self.cell["text"] = (self.cell["text"] + data).strip()
        elif self.item and not self.item["text"]:
            self.item["text"] = data.strip()


def merge(password, rand):
    return "".join(a + b for a, b in zip_longest(password, rand, fillvalue=""))


def digest(password, rand):
    """Empreinte attendue par la page de connexion Netgear (ce n'est pas une protection : MD5 en HTTP)."""
    return hashlib.md5(merge(password, rand).encode()).hexdigest()


def _speed(s):
    m = SPEED.match(s)
    return int(float(m[1]) * (1000 if m[2] in "Gg" else 1)) if m else None


def _mac(html):
    m = MAC.search(html)
    return m[0].lower().replace("-", ":") if m else ""


def _int(s, base=10):
    try:
        return int(s.strip(), base)
    except ValueError:
        return None


def _counts(inputs, cells=()):
    """(reçus, envoyés, erreurs) d'un port, selon les trois façons de les écrire."""
    named = {a["name"].lower(): a.get("value", "") for a in inputs if a.get("name")}
    if "rxpkt" in named:
        return tuple(_int(named.get(k, ""), 16) for k in ("rxpkt", "txpkt", "crcpkt"))
    plain = [_int(a.get("value", "")) for a in inputs if not a.get("name")]
    if len(plain) >= 6 and None not in plain[:6]:
        return tuple(plain[k] * 2 ** 32 + plain[k + 1] for k in (0, 2, 4))
    if len(cells) >= 4:
        return tuple(_int(c["text"]) for c in cells[1:4])
    return None, None, None


def _table_state(page):
    out = {}
    for r in page.rows:
        c = r["cells"]
        at = next((k for k, x in enumerate(c) if x["text"].isdecimal()), None) if r["port"] else None
        cfg = next((k for k, x in enumerate(c) if x["sel"] == "select"), None)
        if at is None or cfg is None or cfg + 1 >= len(c):
            continue
        # Les mots sont traduits d'une langue à l'autre : seul le débit négocié dit si le port est actif.
        out[int(c[at]["text"])] = (c[at + 1]["text"] or c[at + 1]["value"] if cfg - at > 2 else "", _speed(c[cfg + 1]["text"]))
    return out


def _card_state(page):
    out = {}
    for x in page.items:
        v = {a.get("class"): a.get("value", "") for a in x["inputs"]}
        if x["card"] and v.get("port", "").isdecimal():
            out[int(v["port"])] = (v.get("portName", ""), _speed(v.get("LinkedSpeed", "")))
    return out


def _state(page):
    return _card_state(page) or _table_state(page)


def _stats(page):
    rows = {int(r["cells"][0]["text"]): _counts(r["inputs"], r["cells"]) for r in page.rows if r["port"] and r["cells"] and r["cells"][0]["text"].isdecimal()}
    return rows or {int(x["text"]): _counts(x["inputs"]) for x in page.items if x["text"].isdecimal()}


class Session:
    """Une session web sur le switch : le cookie est gardé, ces modèles n'en acceptant que quelques-unes."""
    cookie = ""

    def __init__(self, agent):
        self.agent = agent

    def ask(self, method, path, form=None, strict=True):
        try:
            raw = self.agent.send(method, path, urlencode(form or {}).encode() if method == "POST" else None,
                                  {**({"Cookie": self.cookie} if self.cookie else {}), **(FORM if method == "POST" else {})})
        except HttpError as x:
            if x.status < 400 or x.status in (401, 403):
                raise Expired from None
            raise
        html = raw.decode("utf-8", "replace")
        if strict and self.refused(html):
            raise Expired
        return html


class Netgear(Session):
    brand = "Netgear"
    INFO = (("GET", "/switch_info.cgi"), ("GET", "/switch_info.htm"))
    STATE = (("GET", "/dashboard.cgi"), ("GET", "/status.cgi"), ("POST", "/status.htm"), ("POST", "/status.cgi"))
    STATS = (("GET", "/portStatistics.cgi"), ("POST", "/portStatistics.cgi"), ("POST", "/port_statistics.htm"))

    def __init__(self, agent, password, user, html):
        super().__init__(agent)
        page = Page(html)
        found = NETGEAR.search(page.title) or NETGEAR.search(html)
        self.model = found[0] if found else ""
        self.descr = ("NETGEAR " + self.model).strip()
        self.name, self.mac, self.hash, self.used, self.token = "", "", "", {}, ""
        self.ten = self.model.upper().endswith(("EMX", "512EM"))
        path, field = ("/homepage.html", "LoginPassword") if self.ten else ("/login.cgi", "password")
        out = self.ask("POST", path, {field: digest(password, page.ids["rand"])}, strict=False)
        if self.ten:
            self.token = Page(out).named.get("Gambit", "")
            self.cookie = "gambitCookie=" + self.token if self.token else ""
        else:
            self.cookie = next(("%s=%s" % x for x in self.agent.cookies.items() if x[0].upper().endswith("SID") and x[1]), "")
        if not self.cookie:
            raise Motif("auth")

    def refused(self, html):
        return "rand" in Page(html).ids

    def page(self, kind, tries, read):
        """Première page qui donne quelque chose ; ensuite, toujours la même."""
        if kind in self.used:
            got = read(self._page(*self.used[kind]))
            if not got:
                raise Expired
            return got
        for method, path in tries:
            try:
                got = read(self._page(method, path))
            except (HttpError, Expired):
                continue
            if got:
                self.used[kind] = method, path
                return got

    def _page(self, method, path):
        if self.ten:
            path = "/iss/specific%s?Gambit=%s" % (path, quote(self.token))
        self.html = self.ask(method, path, {"hash": self.hash} if self.hash else None)
        return Page(self.html)

    def about(self, page):
        self.name = page.ids.get("switch_name") or page.ids.get("switchName") or self.name
        self.mac = _mac(self.html) or self.mac
        self.hash = page.ids.get("hash") or page.named.get("hash") or self.hash
        return bool(self.mac or self.hash)

    def ports(self):
        if self.ten:
            info, state, stats = (("GET", "/sysInfo.html"),), (("GET", "/port_settings.html"),), (("GET", "/interface_stats.html"),)
        else:
            info, state, stats = self.INFO, self.STATE, self.STATS
        if not self.mac and "info" not in self.used:
            self.page("info", info, self.about)
        first = "state" not in self.used
        ports = self.page("state", state, _state)
        if not ports:
            raise Motif("parse")
        if first and not self.mac:
            self.about(Page(self.html))
        counts = self.page("stats", stats, _stats) or {}
        return {i: (name, speed, *counts.get(i, (None, None, None))) for i, (name, speed) in ports.items()}

    def out(self):
        self.ask("GET", "/iss/specific/logout.html?Gambit=" + quote(self.token), strict=False) if self.ten else \
            self.ask("POST" if self.hash and self.used.get("state", ("",))[0] == "POST" else "GET", "/logout.cgi", {"hash": self.hash}, strict=False)


def _list(html, name):
    m = re.search(r"\b%s\s*:\s*\[([^\]]*)\]" % name, html)
    return [int(x) for x in re.findall(r"-?\d+", m[1])] if m else []


def _word(html, name):
    m = re.search(r"\b%s\s*:\s*\[\s*(['\"])(.*?)\1" % name, html, re.S)
    return m[2].strip() if m else ""


def _flat(html):
    m = re.search(r"\btmp_info\s*=\s*\"([^\"]*)\"", html)
    n = [int(x) for x in m[1].split() if x.isdecimal()] if m else []
    return [n[k:k + 6] for k in range(0, len(n) - 5, 6)]


class TpLink(Session):
    brand = "TP-Link"
    SPEEDS = {2: 10, 3: 10, 4: 100, 5: 100, 6: 1000}

    def __init__(self, agent, password, user, html):
        super().__init__(agent)
        out = self.ask("POST", "/logon.cgi", {"username": user, "password": password, "logon": "Login"}, strict=False)
        m = re.search(r"\berrType\s*=\s*(\d+)", out)
        if m and m[1] != "0":
            raise Motif("auth")
        sid = self.agent.cookies.get("H_P_SSID")
        self.cookie = "H_P_SSID=" + sid if sid else ""      # sinon le switch reconnaît l'adresse de NetStat
        info = self.ask("GET", "/SystemInfoRpm.htm")
        self.name, self.mac = _word(info, "descriStr"), _mac(info)
        self.descr = _word(info, "hardwareStr") or "TP-Link"

    def refused(self, html):
        return "logon.cgi" in html and "errType" in html

    def ports(self):
        html, stats = self.ask("GET", "/PortSettingRpm.htm"), self.ask("GET", "/PortStatisticsRpm.htm")
        m = re.search(r"\bmax_port_num\s*=\s*(\d+)", html)
        speeds, pkts = _list(html, "spd_act") or [r[3] for r in _flat(html)], _list(stats, "pkts")
        bad = [pkts[k + 1] + pkts[k + 3] for k in range(0, len(pkts) - 3, 4)] or [r[3] + r[5] for r in _flat(stats)]
        n = min(int(m[1]) if m else len(speeds), len(speeds))
        if not n:
            raise Motif("parse")
        # La page ne compte que des paquets : aucun débit ne peut en être tiré.
        return {i + 1: ("", self.SPEEDS.get(speeds[i]), None, None, bad[i] if i < len(bad) else None) for i in range(n)}

    def out(self):
        self.ask("GET", "/Logout.htm", strict=False)


def _front(agent):
    """(famille, page) de la page de connexion, sans rien envoyer d'autre que des lectures."""
    for path in ("/", "/login.cgi", "/login.htm"):
        try:
            html = agent.send("GET", path).decode("utf-8", "replace")
        except HttpError:
            continue
        if "logon.cgi" in html and "errType" in html:
            return TpLink, html
        if Page(html).ids.get("rand") and NETGEAR.search(html):
            return Netgear, html
    return None, ""


def model(agent):
    kind, html = _front(agent)
    if not kind:
        return None
    m = (NETGEAR if kind is Netgear else re.compile(r"\bTL-\w+")).search(html)
    return ("NETGEAR " if kind is Netgear else "TP-Link ") + m[0] if m else kind.brand


class WebSwitch(Poller):
    """Même résultat que `snmp.Switch`, sans voisins ni adresses : ces pages ne les donnent pas."""
    period = 15

    def __init__(self, agent, password, user="", period=None):
        super().__init__(period)
        self.agent, self.password, self.user = agent, password, user
        self.net, self.old, self.driver = {}, {}, None

    def _enter(self):
        kind, html = _front(self.agent)
        if not kind:
            raise Motif("parse")
        self.driver = kind(self.agent, self.password, self.user, html)

    def poll(self):
        if not self.driver:
            self._enter()
        try:
            rows = self.driver.ports()
        except Expired:                 # session périmée, ou quelqu'un d'autre s'est connecté
            self.driver = None
            self._enter()
            try:
                rows = self.driver.ports()
            except Expired:
                raise Motif("parse") from None
        d, now, new, ports = self.driver, time.monotonic(), {}, []
        for i, (name, speed, rx, tx, bad) in sorted(rows.items()):
            new[i], was = (now, tx, rx), self.old.get(i)
            rate = lambda k: (round((new[i][k] - was[k]) * 8 / (now - was[0]) / 1e6, 3)
                              if was and now > was[0] and None not in (new[i][k], was[k]) and new[i][k] >= was[k] else None)
            ports.append({"i": i, "name": name or str(i), "label": str(i), "up": speed is not None, "speed": speed, "poe": None,
                          "down": rate(1), "upl": rate(2), "errors": bad, "lag": False, "power": None})
        self.old = new
        self.net = {"name": d.name, "descr": d.descr, "brand": d.brand, "mac": d.mac, "uptime": None, "ports": ports, "neigh": [], "fdb": {}}

    def quit(self):
        """Rend la session au switch, qui n'en accepte que quelques-unes."""
        d, self.driver = self.driver, None
        try:
            if d:
                d.out()
        except Exception:
            pass                        # le switch la fermera seul
        finally:
            self.agent.close()

    def loop(self, stop):
        try:
            super().loop(stop)
        finally:
            self.quit()
