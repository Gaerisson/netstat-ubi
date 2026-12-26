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
from urllib.parse import urlsplit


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


def _list(item, n):
    def f(v):
        if not isinstance(v, list) or len(v) > n:
            raise ValueError
        return [item(x) for x in v]
    return f


def _match(rx):
    def f(v):
        if not isinstance(v, str) or not re.fullmatch(rx, v):
            raise ValueError
        return v
    return f


_ip = lambda v: str(ipaddress.ip_address(v))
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
    if not isinstance(v, dict) or not set(v) <= {"id", "name", "f", "panels", "theme", "kiosk"}:
        raise ValueError
    name = _text(60)(v.get("name"))
    if not name:
        raise ValueError
    return {"id": _slug(v.get("id")), "name": name, "f": _opts(v.get("f", {}), 2000), "panels": _list(_panel, 40)(v.get("panels", [])),
            "theme": _match(r"[a-z]{0,16}")(v.get("theme", "")), "kiosk": _bool(v.get("kiosk", False))}


class Map(dict):
    """Dictionnaire à clés libres : chaque fiche se complète champ par champ, None la supprime."""
    def __init__(self, key, fields, limit=2000):
        super().__init__(fields)
        self.key, self.limit = key, limit


RULE = {"on": _bool, "value": _num(0, 1e6, float), "hold": _num(0, 86400)}
CHANNEL = {"on": _bool, "url": _hook}
SCHEMA = {
    "lang": _one("auto", "fr", "en"), "theme": _match(r"[a-z]{2,16}"),
    "unifi": {"enabled": _bool, "url": _url, "key": _text(300), "site": _match(r"[A-Za-z0-9_-]{1,40}")},
    "adguard": {"enabled": _bool, "url": _url, "user": _text(100), "password": _text(300)},
    "ha": {"enabled": _bool, "url": _url, "token": _text(1000), "gateway": _match(r"[a-z0-9_]{0,60}"),
           "aps": _list(_match(r"[a-z0-9_]{1,60}"), 20), "wifi": _list(_match(r"[a-z0-9_]{1,60}"), 20)},
    "syslog": {"senders": _list(_ip, 20)},
    "refresh": {"ui": _num(1, 60), "unifi": _num(5, 300), "adguard": _num(2, 60), "isp": _num(1, 30)},
    "keep": {"hours": _num(1, 720), "mb": _num(50, 20480)},
    "wans": Map(_match(r"WAN[2-8]?"), {"name": _text(40), "iface": _match(r"[A-Za-z0-9_.-]{0,15}"), "down": _num(0, 100000), "up": _num(0, 100000)}),
    "devices": Map(_match(r"[0-9a-fA-F:.]{2,45}"), {"name": _text(60), "hidden": _bool, "lan": _bool}),
    "alerts": {"rules": Map(_match(r"[a-z_]{2,20}"), RULE), "cooldown": _num(1, 1440), "sound": _bool,
               "channels": {"ntfy": CHANNEL, "discord": CHANNEL, "webhook": CHANNEL}},
    "overview": _list(_panel, 40), "views": _list(_view, 50), "hosts": _list(_host, 20),
}
SECRETS = (("unifi", "key"), ("adguard", "password"), ("ha", "token"),
           ("alerts", "channels", "ntfy", "url"), ("alerts", "channels", "discord", "url"), ("alerts", "channels", "webhook", "url"))
DEFAULT = {
    "setup": False, "lang": "auto", "theme": "auto", "auth": {"mode": "open", "hash": ""},
    "unifi": {"enabled": False, "url": "", "key": "", "site": "default", "pin": ""},
    "adguard": {"enabled": False, "url": "", "user": "", "password": "", "pin": ""},
    "ha": {"enabled": False, "url": "", "token": "", "pin": "", "gateway": "", "aps": [], "wifi": []},
    "syslog": {"senders": []}, "refresh": {"ui": 1, "unifi": 10, "adguard": 3, "isp": 2}, "keep": {"hours": 24, "mb": 1024},
    "wans": {}, "devices": {}, "overview": [], "views": [], "hosts": [],
    "alerts": {"rules": {}, "cooldown": 30, "sound": False,
               "channels": {c: {"on": False, "url": ""} for c in ("ntfy", "discord", "webhook")}},
}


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
            _merge(cur.setdefault(k, {}), v, dict(schema), at)
            continue
        if k not in schema:
            raise Bad("invalid", at)
        s = schema[k]
        if isinstance(s, dict):
            _merge(cur.setdefault(k, {}), v, s, at)
            continue
        if any(".".join(x) == at for x in SECRETS):
            if v is None:
                cur[k] = ""
                continue
            if v == "" or isinstance(v, bool):     # la page renvoie « enregistré » : on garde l'existant
                continue
        try:
            cur[k] = s(v)
        except (ValueError, TypeError):
            raise Bad("invalid", at) from None


def _fill(base, data):
    for k, v in data.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _fill(base[k], v)
        else:
            base[k] = v
    return base


class Config:
    def __init__(self, path, env):
        self.path, self.lock, self.seq = path, threading.RLock(), 1
        try:
            with open(path, encoding="utf-8") as f:
                self.d = _fill(self._closed(), json.load(f))
        except FileNotFoundError:
            self.d = copy.deepcopy(DEFAULT)
            self._from_env(env)
            if self.d != DEFAULT:
                self._save()        # le mot de passe repris de l'environnement garde la même empreinte d'un démarrage à l'autre
        except (ValueError, TypeError, AttributeError):
            os.replace(path, path + ".bad")
            self.d = self._closed()

    @staticmethod
    def _closed():
        """Fichier abîmé ou incomplet : l'accès reste à choisir, jamais ouvert en silence."""
        d = copy.deepcopy(DEFAULT)
        d["auth"]["mode"] = ""
        return d

    def _from_env(self, env):
        """Premier démarrage : reprend les variables d'environnement (anciens noms compris)."""
        g = lambda *n: next((env[x].strip() for x in n if env.get(x, "").strip()), "")
        split = lambda s: [x.strip() for x in s.split(",") if x.strip()]
        p = {}
        if g("UNIFI_URL"):
            p["unifi"] = {"enabled": bool(g("UNIFI_API_KEY")), "url": g("UNIFI_URL"), "key": g("UNIFI_API_KEY")}
        if g("ADGUARD_URL"):
            p["adguard"] = {"enabled": True, "url": g("ADGUARD_URL"), "user": g("ADGUARD_USER"), "password": g("ADGUARD_PASSWORD")}
        if g("HA_URL") and g("HA_TOKEN"):
            p["ha"] = {"enabled": True, "url": g("HA_URL"), "token": g("HA_TOKEN"), "gateway": g("HA_GATEWAY"),
                       "aps": split(g("HA_APS")), "wifi": split(g("HA_WIFI"))}
        if g("SYSLOG_FROM", "GATEWAY_IP"):
            p["syslog"] = {"senders": split(g("SYSLOG_FROM", "GATEWAY_IP"))}
        if g("CAMERAS"):
            p["devices"] = {i: {"lan": True} for i in split(g("CAMERAS"))}
        for k, v in p.items():
            try:
                self._apply({k: v}, save=False)
            except Bad as e:
                print(f"variable d'environnement ignorée : {e.args[1]}", flush=True)
        pw = g("NETSTAT_PASSWORD", "NETLIVE_PASSWORD")
        if g("NETSTAT_AUTH", "NETLIVE_AUTH").lower() == "off":  # choix explicite : il l'emporte sur un mot de passe resté dans la stack
            self.d["auth"]["mode"], self.d["setup"] = "open", True
        elif pw and len(pw) < 10:   # un mot de passe était voulu : on ne laisse pas la porte ouverte
            self.d["auth"]["mode"] = ""
            print("mot de passe ignoré : 10 caractères minimum ; à choisir dans la page", flush=True)
        elif pw:
            self.d["auth"] = {"mode": "password", "hash": _hash(pw)}
            self.d["setup"] = True

    def __getitem__(self, k):
        return self.d[k]

    def public(self):
        with self.lock:
            d = copy.deepcopy(self.d)
        for *way, last in SECRETS:
            x = d
            for w in way:
                x = x[w]
            x[last] = bool(x[last])
        d["auth"] = {"mode": d["auth"]["mode"]}
        return d

    def _apply(self, patch, save=True):
        with self.lock:
            new = copy.deepcopy(self.d)
            _merge(new, patch, SCHEMA)
            for src, field in (("unifi", "key"), ("adguard", "password"), ("ha", "token")):
                old = self.d[src]
                if new[src]["url"] != old["url"]:
                    if old["url"] and old[field] and not (isinstance(patch[src].get(field), str) and patch[src][field]) and patch[src].get(field, "") is not None:
                        raise Bad("secret", f"{src}.{field}")     # un secret ne part jamais vers une autre adresse
                    new[src]["pin"] = ""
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
            if self.d[src]["pin"] != value:
                self.d[src]["pin"] = value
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

    def check(self, pw):
        try:
            salt, h = self.d["auth"]["hash"].split("$")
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


def _hash(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()
