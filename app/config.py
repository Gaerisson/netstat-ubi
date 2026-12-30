"""Réglages : un fichier JSON lisible par le seul service, validé à l'écriture. Les secrets n'en ressortent jamais."""
import copy
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from urllib.parse import urlsplit

from .kinds import TYPES
from .plan import fault


class Bad(ValueError):
    """Réglage refusé : (motif, champ)."""


def _bool(v):
    if not isinstance(v, bool):
        raise ValueError
    return v


def _text(n):
    def f(v):
        if not isinstance(v, str) or len(v) > n or any(ord(c) < 32 for c in v):
            raise ValueError
        return v.strip()
    return f


def _num(lo, hi, kind=int):
    def f(v):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
            raise ValueError
        return kind(v)
    return f


def _one(*l):
    def f(v):
        if v not in l:
            raise ValueError
        return v
    return f


def _url(v):
    v = _text(500)(v).rstrip("/")
    if v:
        u = urlsplit(v)
        if u.scheme not in ("http", "https") or not u.hostname or "@" in u.netloc or u.query or u.fragment or " " in v:
            raise ValueError
        u.port
    return v


def _hook(v):
    v = _text(1000)(v)
    if v:
        u = urlsplit(v)
        if u.scheme not in ("http", "https") or not u.hostname or " " in v:
            raise ValueError
        u.port
    return v


def _target(v):
    """Cible d'une sonde : adresse, nom, ou adresse web ; jamais d'identifiants dedans."""
    if not isinstance(v, str) or not 0 < len(v) <= 300 or re.search(r"[\s\x00-\x1f<>\"\\]", v):
        raise ValueError
    u = urlsplit(v if "://" in v else "//" + v)
    if "@" in u.netloc or u.scheme not in ("", "http", "https") or not u.netloc:
        raise ValueError
    return v


def _list(item, n):
    def f(v):
        if not isinstance(v, list) or len(v) > n:
            raise ValueError
        return [item(x) for x in v]
    return f


def _note(v):
    """Texte libre sur plusieurs lignes."""
    if not isinstance(v, str) or len(v) > 500 or any(ord(c) < 32 and c not in "\n\t" for c in v):
        raise ValueError
    return v.strip()


def _match(rx):
    def f(v):
        if not isinstance(v, str) or not re.fullmatch(rx, v):
            raise ValueError
        return v
    return f


_ip = lambda v: str(ipaddress.ip_address(v))
def _place(v):
    """Destination : une adresse ou un nom de domaine."""
    try:
        return _ip(_text(253)(v))
    except ValueError:
        return _match(r"(?=.{3,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")(v.lower() if isinstance(v, str) else v)
_ip4 = lambda v: str(ipaddress.IPv4Address(v)) if isinstance(v, str) else _bool(None)
def _page(v):
    """Nom d'une page de statut Uptime Kuma, ou son adresse complète collée telle quelle."""
    return _match(r"[a-z0-9-]{0,80}")(_text(500)(v).rsplit("/status/", 1)[-1].strip("/").lower())


_slug = _match(r"[a-z0-9][a-z0-9-]{0,39}")
_host = _match(r"[A-Za-z0-9.-]{1,120}")


def _opts(v, size):
    """Petit dictionnaire de valeurs simples (filtre, options d'un widget)."""
    if not isinstance(v, dict):
        raise ValueError
    v = {str(k)[:12]: x for k, x in v.items() if isinstance(x, (str, int, bool))}
    if len(json.dumps(v)) > size:
        raise ValueError
    return v


def _panel(v):
    """Un widget : son nom seul (taille d'origine), ou {id, w, h, o} sur une grille de 12 colonnes."""
    if isinstance(v, str):
        return _slug(v)
    if not isinstance(v, dict) or not set(v) <= {"id", "w", "h", "o"}:
        raise ValueError
    out = {"id": _slug(v.get("id")), "w": _num(2, 12)(v.get("w")), "h": _num(2, 12)(v.get("h"))}
    if v.get("o"):
        if not isinstance(v["o"], dict) or any(isinstance(x, (list, dict)) for x in v["o"].values()):
            raise ValueError
        out["o"] = _opts(v["o"], 1000)
    return out


def _view(v):
    if not isinstance(v, dict) or not set(v) <= {"id", "name", "f", "panels", "theme", "kiosk", "cols"}:
        raise ValueError
    name = _text(60)(v.get("name"))
    if not name:
        raise ValueError
    return {"id": _slug(v.get("id")), "name": name, "f": _opts(v.get("f", {}), 2000), "panels": _list(_panel, 40)(v.get("panels", [])),
            "theme": _match(r"[a-z]{0,16}")(v.get("theme", "")), "kiosk": _bool(v.get("kiosk", False)),
            "cols": _match(r"[a-z0-9:,-]{0,200}")(v.get("cols", ""))}


class Map(dict):
    """Dictionnaire à clés libres : chaque fiche se complète champ par champ, None la supprime."""
    def __init__(self, key, fields, limit=2000, blank=None):
        super().__init__(fields)
        self.key, self.limit, self.blank = key, limit, blank or {}


def _maybe(f):
    return lambda v: None if v is None else f(v)


_node = _match(r"[0-9A-Za-z:._-]{1,60}")
RULE = {"on": _bool, "value": _num(0, 1e6, float), "hold": _num(0, 86400), "wall": _one("", "yes", "no")}
_sev = _one("info", "warn", "bad")
CHANNEL = {"on": _bool, "url": _hook, "min": _sev}
TELEGRAM = {"on": _bool, "token": _match(r"(\d{3,20}:[A-Za-z0-9_-]{20,100})?"), "chat": _match(r"(-?\d{1,20}|@[A-Za-z0-9_]{4,32})?"), "min": _sev}


def _net(v):
    from .modules.scan import subnet
    return str(subnet(v))


SCHEMA = {
    "lang": _one("auto", "fr", "en"), "theme": _match(r"[a-z]{2,16}"),
    "actions": {"enabled": _bool, "key": _text(300)}, "packets": {"enabled": _bool},
    "unifi": {"enabled": _bool, "url": _url, "key": _text(300), "site": _match(r"[A-Za-z0-9_-]{1,40}"), "images": _bool},
    "adguard": {"enabled": _bool, "url": _url, "user": _text(100), "password": _text(300)},
    "ha": {"enabled": _bool, "url": _url, "token": _text(1000), "gateway": _match(r"[a-z0-9_]{0,60}"),
           "aps": _list(_match(r"[a-z0-9_]{1,60}"), 20), "wifi": _list(_match(r"[a-z0-9_]{1,60}"), 20)},
    "kuma": {"enabled": _bool, "url": _url, "key": _text(300), "page": _page},
    "proxmox": Map(_slug, {"enabled": _bool, "name": _text(60), "url": _url, "token": _text(300)}, 20,
                   {"enabled": True, "name": "", "url": "", "token": "", "pin": ""}),
    "machines": Map(_slug, {"enabled": _bool, "name": _text(60), "url": _url}, 40, {"enabled": True, "name": "", "url": "", "pin": ""}),
    "npm": {"enabled": _bool, "url": _url, "user": _text(100), "password": _text(300)},
    "frp": {"enabled": _bool, "url": _url, "user": _text(100), "password": _text(300)}, "portainer": {"enabled": _bool, "url": _url, "key": _text(300), "updates": _bool},
    "services": {"items": Map(_match(r"[A-Za-z0-9_.:/-]{1,160}"), {"name": _text(60), "icon": _match(r"[a-z0-9-]{0,20}"), "hidden": _bool}, 2000, {"name": "", "icon": "", "hidden": False}),
                 "order": _list(_match(r"[A-Za-z0-9_.:-]{1,80}"), 60), "folded": _list(_match(r"[A-Za-z0-9_.:-]{1,80}"), 60)},
    "outages": {"enabled": _bool, "apps": Map(_match(r"[a-z0-9_-]{1,40}"), {"show": _one("always", "never")}, 200),
                "pages": Map(_slug, {"name": _text(60), "url": _url}, 20, {"name": "", "url": ""})},
    "intel": {"enabled": _bool, "key": _text(300), "ok": _list(_place, 200)},
    "mqtt": {"enabled": _bool, "host": _match(r"[A-Za-z0-9.-]{0,120}"), "port": _num(1, 65535), "tls": _bool, "user": _text(120), "password": _text(300)},
    "monitors": Map(_slug, {"name": _text(60), "kind": _one("ping", "tcp", "http", "dns", "cert"), "target": _target, "port": _num(0, 65535),
                            "every": _num(20, 3600), "timeout": _num(1, 30), "retries": _num(0, 10), "on": _bool, "pause": _bool,
                            "dev": _text(60), "expect": _text(100)}, 100,
                    {"name": "", "kind": "ping", "target": "", "port": 0, "every": 60, "timeout": 5, "retries": 2, "on": True, "pause": False,
                     "dev": "", "expect": ""}),
    "syslog": {"senders": _list(_ip, 20)},
    "refresh": {"ui": _num(1, 60), "unifi": _num(5, 300), "adguard": _num(2, 60), "isp": _num(1, 30)},
    "keep": {"hours": _num(1, 720), "mb": _num(50, 20480)},
    "wans": Map(_match(r"WAN[2-8]?"), {"name": _text(40), "iface": _match(r"[A-Za-z0-9_.-]{0,15}"), "down": _num(0, 100000), "up": _num(0, 100000)}),
    "devices": Map(_match(r"[0-9a-fA-F:.]{2,45}"), {"name": _text(60), "note": _note, "hidden": _bool, "quiet": _bool, "lan": _bool, "nocheck": _bool, "track": _bool, "type": _one("", *TYPES)}),
    "audit": {"on": _bool, "hour": _num(0, 23), "nets": _list(_net, 20), "every": _one(6, 12, 24, 168), "ports": _one("usual", "wide")},
    "alerts": {"rules": Map(_match(r"[a-z0-9_]{2,20}"), RULE), "cooldown": _num(1, 1440), "sound": _bool, "noise": _one("group", "list", "hide"), "normal": _list(_ip, 200),
               "wall": {"on": _bool, "min": _sev, "secs": _num(0, 3600)},
               "quiet": {"on": _bool, "from": _num(0, 23), "to": _num(0, 23)}, "group": _num(0, 300),
               "weekly": {"on": _bool, "day": _num(0, 6), "hour": _num(0, 23)},
               "channels": {"ntfy": CHANNEL, "discord": CHANNEL, "telegram": TELEGRAM, "webhook": CHANNEL}},
    "plan": {"ranges": Map(_slug, {"name": _text(40), "from": _ip4, "to": _ip4, "types": _list(_one(*TYPES), len(TYPES))}, 60, {"name": "", "from": "", "to": "", "types": []}),
             "ok": Map(_match(r"[0-9a-f:]{17}"), {"in": _match(r"-|[a-z0-9][a-z0-9-]{0,39}")})},
    "topo": {"nodes": Map(_node, {"name": _text(60), "icon": _one("", *TYPES), "group": _text(40), "parent": _match(r"[0-9A-Za-z:._-]{0,60}"), "port": _maybe(_num(0, 9999)),
                                  "hidden": _bool, "x": _maybe(_num(-50000, 50000)), "y": _maybe(_num(-50000, 50000)), "added": _one("", "sw", "ap", "dev")}),
             "links": Map(_slug, {"a": _node, "b": _node, "label": _text(60)}, 200)},
    "switches": Map(_slug, {"enabled": _bool, "name": _text(60), "host": _host, "port": _num(1, 65535), "version": _one("2c", "3", "web"), "community": _text(200),
                            "user": _text(100), "auth": _one("md5", "sha", "sha256", "sha512"), "password": _text(200)}, 50,
                    {"enabled": True, "name": "", "host": "", "port": 161, "version": "3", "community": "", "user": "", "auth": "sha", "password": ""}),
    "overview": _list(_panel, 40), "views": _list(_view, 50), "hosts": _list(_host, 20),
}
SECRETS = (("events", "key"), ("unifi", "key"), ("actions", "key"), ("actions", "code"), ("adguard", "password"), ("ha", "token"),
           ("kuma", "key"), ("proxmox", "*", "token"), ("npm", "password"), ("frp", "password"), ("portainer", "key"), ("intel", "key"),
           ("mqtt", "user"), ("mqtt", "password"),
           ("alerts", "channels", "ntfy", "url"), ("alerts", "channels", "discord", "url"), ("alerts", "channels", "webhook", "url"),
           ("alerts", "channels", "telegram", "token"),
           ("switches", "*", "community"), ("switches", "*", "password"))


def check(name, b):
    """Fiche d'un commutateur ou d'une sonde vérifiée sans être enregistrée, pour un essai."""
    m, out = SCHEMA[name], {}
    for k, f in m.items():
        try:
            out[k] = f(b.get(k, m.blank[k]))
        except (ValueError, TypeError):
            raise Bad("invalid", f"{name}.{k}") from None
    return out


DEFAULT = {
    "events": {"key": ""},      # empreinte du jeton qui permet d'envoyer des événements
    "setup": False, "lang": "auto", "theme": "auto", "auth": {"mode": "open", "hash": ""},
    "actions": {"enabled": False, "key": "", "code": "", "retype": False},      # clé d'écriture à part ; empreinte du code ; code oublié : clé à ressaisir
    "packets": {"enabled": False},
    "unifi": {"enabled": False, "url": "", "key": "", "site": "default", "images": True, "pin": ""},
    "adguard": {"enabled": False, "url": "", "user": "", "password": "", "pin": ""},
    "ha": {"enabled": False, "url": "", "token": "", "pin": "", "gateway": "", "aps": [], "wifi": []},
    "kuma": {"enabled": False, "url": "", "key": "", "page": "", "pin": ""},
    "proxmox": {}, "machines": {},
    "npm": {"enabled": False, "url": "", "user": "", "password": "", "pin": ""},
    "frp": {"enabled": False, "url": "", "user": "", "password": "", "pin": ""}, "portainer": {"enabled": False, "url": "", "key": "", "pin": "", "updates": True}, "services": {"items": {}, "order": [], "folded": []}, "monitors": {},
    "outages": {"enabled": False, "apps": {}, "pages": {}}, "intel": {"enabled": False, "key": "", "ok": []},
    "mqtt": {"enabled": False, "host": "", "port": 1883, "tls": False, "user": "", "password": "", "pin": ""},
    "syslog": {"senders": []}, "refresh": {"ui": 1, "unifi": 10, "adguard": 3, "isp": 2}, "keep": {"hours": 24, "mb": 1024},
    "wans": {}, "devices": {}, "plan": {"ranges": {}, "ok": {}}, "topo": {"nodes": {}, "links": {}}, "switches": {}, "overview": [], "views": [], "hosts": [],
    "audit": {"on": True, "hour": 3, "nets": [], "every": 24, "ports": "usual"},     # contrôles de sécurité réguliers : rien tant qu'aucun réseau n'est choisi
    "alerts": {"rules": {}, "cooldown": 30, "sound": False, "noise": "group", "normal": [], "wall": {"on": True, "min": "bad", "secs": 120},
               "quiet": {"on": False, "from": 22, "to": 7}, "group": 20, "weekly": {"on": False, "day": 0, "hour": 9},     # heures locales, lundi = 0
               "channels": {**{c: {"on": False, "url": "", "min": "info"} for c in ("ntfy", "discord", "webhook")},
                            "telegram": {"on": False, "token": "", "chat": "", "min": "info"}}},
}


def _secret(at):
    way = at.split(".")
    return any(len(s) == len(way) and all(a in ("*", b) for a, b in zip(s, way)) for s in SECRETS)


def _merge(cur, patch, schema, path=""):
    if not isinstance(patch, dict):
        raise Bad("invalid", path)
    for k, v in patch.items():
        at = f"{path}.{k}" if path else str(k)
        if isinstance(schema, Map):
            try:
                schema.key(k)
            except (ValueError, TypeError):
                raise Bad("invalid", path) from None
            if v is None:
                cur.pop(k, None)
                continue
            if k not in cur and len(cur) >= schema.limit:
                raise Bad("invalid", path)
            _merge(cur.setdefault(k, dict(schema.blank)), v, dict(schema), at)
            continue
        if k not in schema:
            raise Bad("invalid", at)
        s = schema[k]
        if isinstance(s, dict):
            _merge(cur.setdefault(k, {}), v, s, at)
            continue
        if _secret(at):
            if v is None:
                cur[k] = ""
                continue
            if v == "" or isinstance(v, bool):     # la page renvoie « enregistré » : on garde l'existant
                continue
        try:
            cur[k] = s(v)
        except (ValueError, TypeError):
            raise Bad("invalid", at) from None


def _former(d):
    """Réglages d'une version précédente : jusqu'à la 1.6, un seul serveur Proxmox."""
    p = d.get("proxmox")
    if isinstance(p, dict) and isinstance(p.get("url"), str):
        d["proxmox"] = {"pve": {"enabled": bool(p.get("enabled")), "name": "", "url": p["url"], "token": p.get("token") or "", "pin": p.get("pin") or ""}} if p["url"] else {}
    return d


def _fill(base, data):
    for k, v in data.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _fill(base[k], v)
        else:
            base[k] = v
    return base


class Config:
    def __init__(self, path):
        self.path, self.lock, self.seq = path, threading.RLock(), 1
        try:
            with open(path, encoding="utf-8") as f:
                self.d = _fill(self._closed(), _former(json.load(f)))
        except FileNotFoundError:
            self.d = copy.deepcopy(DEFAULT)
        except (ValueError, TypeError, AttributeError):
            os.replace(path, path + ".bad")
            self.d = self._closed()

    @staticmethod
    def _closed():
        """Fichier abîmé ou incomplet : l'accès reste à choisir, jamais ouvert en silence."""
        d = copy.deepcopy(DEFAULT)
        d["auth"]["mode"] = ""
        return d

    def __getitem__(self, k):
        return self.d[k]

    def public(self):
        with self.lock:
            d = copy.deepcopy(self.d)
        for *way, last in SECRETS:
            l = [d]
            for w in way:
                l = [y for x in l for y in (x.values() if w == "*" else [x[w]])]
            for x in l:
                x[last] = bool(x.get(last))
        d["auth"] = {"mode": d["auth"]["mode"]}
        d["actions"].pop("retype")
        return d

    def _apply(self, patch, save=True):
        with self.lock:
            new = copy.deepcopy(self.d)
            _merge(new, patch, SCHEMA)
            for src, field in (("unifi", "key"), ("adguard", "password"), ("ha", "token"), ("kuma", "key"), ("npm", "password"), ("frp", "password"), ("portainer", "key")):
                old = self.d[src]
                if new[src]["url"] != old["url"]:
                    if old["url"] and old[field] and not (isinstance(patch[src].get(field), str) and patch[src][field]) and patch[src].get(field, "") is not None:
                        raise Bad("secret", f"{src}.{field}")     # un secret ne part jamais vers une autre adresse
                    new[src]["pin"] = ""
                    if src == "unifi" and old["url"] and not (isinstance((patch.get("actions") or {}).get("key"), str) and patch["actions"]["key"]):
                        new["actions"].update(key="", enabled=False)          # la clé d'écriture ne sert qu'à la passerelle pour laquelle elle a été saisie
            old, now, typed = self.d["mqtt"], new["mqtt"], patch.get("mqtt") or {}
            moved = (now["host"], now["port"]) != (old["host"], old["port"])
            if old["host"] and (moved or old["tls"] and not now["tls"]):        # ni vers un autre courtier, ni en clair sans l'avoir redonné
                for field in ("user", "password"):
                    if old[field] and now[field] and not (isinstance(typed.get(field), str) and typed[field]):
                        raise Bad("secret", f"mqtt.{field}")
            if moved:
                now["pin"] = ""
            typed = (patch.get("unifi") or {}).get("key")
            if isinstance(typed, str) and typed:
                new["actions"]["retype"] = False      # qui ressaisit la clé prouve qu'il la détient
            for k, s in new["proxmox"].items():
                old, typed = self.d["proxmox"].get(k) or {}, (patch.get("proxmox") or {}).get(k) or {}
                if old and s["url"] != old["url"]:
                    if old["url"] and old["token"] and s["token"] and not (isinstance(typed.get("token"), str) and typed["token"]):
                        raise Bad("secret", f"proxmox.{k}.token")
                    s["pin"] = ""
            for k, s in new["machines"].items():
                old = self.d["machines"].get(k)
                if old and s["url"] != old["url"]:
                    s["pin"] = ""
            for k, s in new["switches"].items():
                old, typed = self.d["switches"].get(k) or {}, (patch.get("switches") or {}).get(k) or {}
                if old and (s["host"], s["port"]) != (old["host"], old["port"]):
                    for field in ("community", "password"):
                        if old[field] and s[field] and not (isinstance(typed.get(field), str) and typed[field]):
                            raise Bad("secret", f"switches.{k}.{field}")
                if old and s["version"] == "web" != old["version"] and old["password"] and s["password"] and not (isinstance(typed.get("password"), str) and typed["password"]):
                    raise Bad("secret", f"switches.{k}.password")       # une page web le reçoit sans chiffrement : à redonner exprès
            if "plan" in patch:
                if wrong := fault(new["plan"]["ranges"]):
                    raise Bad(wrong[0], f"plan.ranges.{wrong[1]}")
                new["plan"]["ok"] = {m: o for m, o in new["plan"]["ok"].items() if o.get("in") == "-" or o.get("in") in new["plan"]["ranges"]}
            gone = {k for k, n in self.d["topo"]["nodes"].items() if n.get("added") and k not in new["topo"]["nodes"]}      # un équipement ajouté part avec ses liens
            new["topo"]["links"] = {k: l for k, l in new["topo"]["links"].items() if not {l["a"], l["b"]} & gone}
            self.d = new
            if save:
                self._save()

    def update(self, patch):
        self._apply(patch)

    def _save(self):
        self.seq += 1
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.d, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def pin(self, src, value):
        with self.lock:
            kind, _, k = src.partition(":")
            c = self.d[kind].get(k) if k else self.d[kind]
            if c and c["pin"] != value:
                c["pin"] = value
                self._save()

    def set_password(self, pw):
        if not isinstance(pw, str) or not 10 <= len(pw) <= 200:
            raise Bad("password", "auth.password")
        with self.lock:
            self.d["auth"], self.d["setup"] = {"mode": "password", "hash": _hash(pw)}, True
            self._save()

    def set_open(self):
        with self.lock:
            self.d["auth"], self.d["setup"] = {"mode": "open", "hash": ""}, True
            self._save()

    def set_events(self, on):
        """Nouveau jeton d'envoi, rendu une seule fois ; l'ancien cesse de fonctionner."""
        tok = secrets.token_urlsafe(32) if on else ""
        with self.lock:
            self.d["events"]["key"] = hashlib.sha256(tok.encode()).hexdigest() if tok else ""
            self._save()
        return tok

    def may_send(self, tok):
        k = self.d["events"]["key"]
        return bool(k) and hmac.compare_digest(hashlib.sha256(tok.encode("utf8", "replace")).hexdigest(), k)

    def set_code(self, code):
        """Code d'action : il ouvre les modifications de la passerelle, pas la lecture de la page."""
        if not isinstance(code, str) or not 6 <= len(code) <= 64:
            raise Bad("code", "code")
        with self.lock:
            self.d["actions"]["code"] = _hash(code)
            self._save()

    def drop_actions(self):
        """Sans cela, oublier le code suffirait pour en choisir un autre et écrire avec la clé de lecture enregistrée."""
        with self.lock:
            self.d["actions"] = {**copy.deepcopy(DEFAULT["actions"]), "retype": True}
            self._save()

    def check(self, pw, where=("auth", "hash")):
        try:
            salt, h = self.d[where[0]][where[1]].split("$")
        except ValueError:
            return False
        return hmac.compare_digest(_hash(pw, salt).split("$")[1], h)

    def senders(self):
        l = []
        try:
            l.append(_ip(urlsplit(self.d["unifi"]["url"]).hostname))
        except ValueError:
            pass
        return list(dict.fromkeys(l + self.d["syslog"]["senders"]))


class Tries:
    """Essais comptés sur 5 minutes, par adresse et, si demandé, toutes adresses confondues."""
    def __init__(self, each=5, total=0, clock=time.time):
        self.each, self.total, self.clock, self.fails, self.lock = each, total, clock, {}, threading.Lock()

    def attempt(self, ip, check):
        """200, 403 (faux) ou 429 (trop d'essais)."""
        now = self.clock()
        with self.lock:
            for k in [k for k, d in self.fails.items() if not d or now - d[-1] > 300]:
                del self.fails[k]
            d = self.fails.setdefault(ip, deque(maxlen=self.each))
            while d and now - d[0] > 300:
                d.popleft()
            if len(d) >= self.each or self.total and sum(len(x) for x in self.fails.values()) >= self.total:
                return 429
            d.append(now)               # compté avant le calcul : des essais simultanés ne passent pas entre les mailles
        if not check():
            return 403
        with self.lock:
            self.fails.pop(ip, None)
        return 200


def _hash(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()
