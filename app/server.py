"""Serveur web de NetStat Ubi : pages, accès, réglages, flux en direct. Bibliothèque standard seulement."""
import csv
import datetime
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import mimetypes
import os
import re
import select
import secrets
import signal
import socket
import sqlite3
import threading
import time
import urllib.request
import zlib
from collections import deque
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from . import VERSION
from .auditor import GATE, WARM, Auditor, Skip
from .alerts import RULES, Alerts, Notifier, text
from .audit import STATE, WEEK, accept, doors, findings, local, mixed, score, shipped
from .apps import APPS, TALKS, app_of
from .actions import OPEN, Actions, Gate, Lock, Refus, dhcp_view, motif, ports_view
from .config import DEFAULT, SCHEMA, Bad, Config, Tries, _page, _url, check
from .images import Images
from .diary import Diary
from .journal import Deeds
from .kinds import agree, doubt, kind, sound
from .plan import review
from .modules.detect import Detect, address
from .modules.frp import Frp
from .modules.intel import Intel
from .modules.kuma import Kuma
from .modules.monitor import Monitors, aimed, probe
from .modules.mqtt import MALWARE, THREATS, Bridge, probe as mqtt_probe, slug
from .modules.npm import Npm
from .modules.outages import PAGES as STATUS_PAGES, Outages
from .modules.portainer import Portainer
from .modules.exporter import Exporter
from .modules.proxmox import Proxmox
from .modules.scan import Scan, subnet
from .modules.snmp import Agent, Switch
from .modules.webswitch import WebSwitch
from .modules.tools import HOME, Stop, Toolbox
from .dnstime import reach
from .names import Names
from .net import Client, HttpError, code
from .packets.capture import Capture, No
from .parse import incoming
from .sources import AdGuard, Domains, Geo, HomeAssistant, Poller, Syslog
from .noise import calm, digest, forwarded, home
from .threats import Threats
from .store import Store
from .topology import build
from .unifi import Unifi, measures
from .usage import Meter

SPANS = (3600, 86400, 604800)
BRANDS = {re.sub(r"[^a-z0-9]", "", x.lower()): i for i, (n, *_) in APPS.items() for x in (i, n)}
STATIC = os.path.join(os.path.dirname(__file__), "static")
CSP = ("default-src 'none';script-src 'self';style-src 'self';img-src 'self' data:;connect-src 'self';manifest-src 'self';"
       "form-action 'self';base-uri 'none';frame-ancestors 'none'")
SAMPLE, MAX_STREAMS, SESSION, BODY, EVENTS = 40, 20, 7 * 86400, 65536, 1 << 20
SPEED = 256 << 20        # plus gros envoi d'un essai de débit
SOURCES = ("unifi", "adguard", "ha")
MODULES = ("kuma", "npm", "frp", "portainer", "outages", "intel", "mqtt")            # facultatifs, éteints par défaut
TASTE = ("setup", "services", "lang", "theme", "overview", "views", "topo")          # préférences d'affichage : rien à consigner
MULTI = ("proxmox", "machines")         # plusieurs de chaque, désignés par « sorte:nom »
SECRET = {"unifi": "key", "adguard": "password", "ha": "token", "kuma": "key", "proxmox": "token", "npm": "password", "frp": "password", "portainer": "key"}
LABEL = {"unifi": "UniFi", "adguard": "AdGuard Home", "ha": "Home Assistant", "kuma": "Uptime Kuma", "proxmox": "Proxmox", "npm": "Nginx Proxy Manager", "frp": "FRP", "portainer": "Portainer", "outages": "Pages d'état / Status pages", "mqtt": "Home Assistant (MQTT)", "intel": "Listes de réputation / Reputation lists"}
GEO, GEO_MAX = "dbip-country-lite.csv.gz", 30 << 20
EMPTY = {"gateway": None, "wans": [], "aps": [], "near": None, "switches": [], "clients": [], "wifi": {}, "vpn": None, "health": {}}
CSV = (("t", "time"), ("k", "source"), ("s", "direction"), ("b", "blocked"), ("src", "from"), ("sp", "from_port"), ("dst", "to"), ("p", "to_port"),
       ("pr", "protocol"), ("dom", "domain"), ("cc", "country"), ("rule", "rule"), ("w", "interface"), ("n", "count"), ("x", "risk"))
dumps = lambda x: json.dumps(x, ensure_ascii=False, separators=(",", ":"))


def download(url):
    """Lit un fichier public, sans jamais dépasser la taille prévue."""
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "NetStat-Ubi"}), timeout=30) as r:
        data = r.read(GEO_MAX + 1)
    if len(data) > GEO_MAX:
        raise ValueError("size")
    return data


class Gateway(Poller, Unifi):
    def __init__(self, *a, period=None, **k):
        Poller.__init__(self, period)
        Unifi.__init__(self, *a, **k)


class Auth:
    """Sessions signées. La clé dépend du mot de passe : le changer ferme toutes les sessions."""
    def __init__(self, conf, key):
        self.conf, self.key, self.tries = conf, key, Tries()

    @property
    def mode(self):
        return self.conf["auth"]["mode"]

    def _sign(self, s):
        k = hmac.new(self.key, self.conf["auth"]["hash"].encode(), hashlib.sha256).digest()
        return hmac.new(k, s.encode(), hashlib.sha256).hexdigest()

    def token(self):
        s = f"{int(time.time()) + SESSION}.{secrets.token_hex(8)}"
        return f"{s}.{self._sign(s)}"

    def valid(self, tok):
        s, _, sig = (tok or "").rpartition(".")
        if self.mode != "password" or not s or not hmac.compare_digest(sig.encode(), self._sign(s).encode()):
            return False
        end = s.split(".")[0]
        return end.isdigit() and int(end) > time.time()

    def attempt(self, ip, pw):
        """200, 403 (faux) ou 429 (trop d'essais : 5 par tranche de 5 min et par adresse)."""
        return self.tries.attempt(ip, lambda: self.conf.check(pw))


class App:
    def __init__(self, env, data):
        self.conf = Config(os.path.join(data, "config.json"))
        self.path = os.path.join(data, "netstat.db")
        self.store = Store(self.path)
        self.domains = Domains(self.store)
        self.data, self.download, self.geo_lock = data, download, threading.Lock()
        self.isp, self.isp_log = {"t": 0, "w": []}, deque(maxlen=180)
        self.geo = Geo(next((p for n in ("dbip-country-lite.csv.gz", "dbip-country-lite.csv") if os.path.isfile(p := os.path.join(data, n))), None))
        self.threats, self.threat_n, self.wanted_at = Threats(self.store), self.store.threat_count(), 0
        self.syslog = Syslog(self.store, self.domains, self.geo, threats=self.threats)
        self.notifier = Notifier(self.conf)
        self.alerts = Alerts(self.conf, self.store, self._notify)
        last = next((a for a in self.store.alerts(20) if a["kind"] not in ("weekly", "more", "test")), None)
        self.ha_last, self.ha_turn, self.ha_score = last and (last["kind"], last["data"]), threading.Lock(), (0, None)
        self.auth = Auth(self.conf, self._key(os.path.join(data, "session.key")))
        self.port, self.sysport = int(env.get("WEB_PORT") or 8095), int(env.get("SYSLOG_PORT") or 5514)
        self.lock, self.setup_lock, self.stop, self.wake = threading.RLock(), threading.Lock(), threading.Event(), threading.Event()
        self.fetch, self.run, self.streams, self.started, self.t0 = {}, {}, 0, False, time.time()
        self.ips, self.last_seen, self.out_seen, self.measured, self.slow_data = {}, {}, {}, None, {}
        self.limits_t, self.limits_v = 0, None
        self.cache, self.cache_t, self.slow_t = {}, 0, -99.
        self.meter, self.known, self.flows, self.flow_lock = Meter(), {}, {}, threading.Lock()
        self.scan, self.detect = Scan(), Detect()
        self.tools = Toolbox(avoid=lambda: self.honeypots()[0])
        self.speed, self.speeding = 6, threading.Lock()     # essai de débit du navigateur : durée, un seul à la fois
        self.dns, self.images = Names(), Images(os.path.join(data, "img"))
        self.monitors = Monitors(self.store, self.conf, avoid=lambda: self.honeypots()[0])
        self.unlock, self.every = Lock(self.conf), 2
        self.actions = Actions(os.path.join(data, "actions.json"), self._gate, self._vital, geo=lambda ip: self.geo.get(ip))
        self.actions.feeds = self.feeds
        self.deeds = Deeds(os.path.join(data, "services.json"))
        self.diary, self.was = Diary(os.path.join(data, "diary.json")), {}
        self.capture = Capture(os.path.join(data, "captures"))
        self.tables, self.tables_lock, self.rights, self.pause = None, threading.Lock(), None, .4
        self.traps, self.traps_lock = (None, 0, [], ""), threading.Lock()
        self.auditor, self.doors_at = Auditor(self), (0, {})
        self.files = self._files()
        self.reload()

    @staticmethod
    def _key(path):
        try:
            with open(path, "rb") as f:
                k = f.read()
            if len(k) >= 32:
                return k
        except FileNotFoundError:
            pass
        k = secrets.token_bytes(32)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(k)
        return k

    @staticmethod
    def _files():
        """Fichiers de l'interface, compressés une seule fois et gardés en mémoire."""
        out = {}
        for d, _, names in os.walk(STATIC):
            for n in names:
                p = os.path.join(d, n)
                with open(p, "rb") as f:
                    raw = f.read()
                kind = {".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml",
                        ".webmanifest": "application/manifest+json"}.get(os.path.splitext(n)[1]) or mimetypes.guess_type(n)[0] or "application/octet-stream"
                url = "/" + os.path.relpath(p, STATIC).replace(os.sep, "/")
                out["/" if url == "/index.html" else url] = (kind, raw, gzip.compress(raw, 9, mtime=0), '"' + hashlib.sha256(raw).hexdigest()[:20] + '"')
        return out

    # --- vie du service ---
    def start(self):
        self.started = True
        self.diary.add("system", "info", "start", {"v": VERSION})
        for f in (lambda: self.syslog.listen(self.sysport, self.stop), lambda: self.syslog.loop(self.stop), lambda: self.notifier.loop(self.stop), lambda: self.auditor.loop(self.stop),
                  self._writer, self._watcher, self._slower, self._closer, self._namer):
            threading.Thread(target=f, daemon=True).start()
        for name in self.run:
            self._launch(name)
        self.monitors.start()

    def close(self):
        self.stop.set()
        self.wake.set()
        self.diary.save()
        self.scan.stop()
        self.detect.stop()
        self.auditor.checks.stop()
        self.tools.stop()
        self.capture.clear()
        for _, _, stop in list(self.run.values()):
            stop.set()
        self.monitors.close()
        self.store.close()

    def _writer(self):
        n = 0
        while not self.stop.wait(1):
            self.store.flush()
            n += 1
            if n % 300 == 1:
                self.store.purge()

    def _guard(self, f):
        try:
            f()
        except Exception as x:          # une erreur ponctuelle (base occupée…) ne doit pas arrêter la surveillance
            print(f"{f.__name__} : {type(x).__name__} {str(x)[:120]}", flush=True)
            why = {"why": str(x)[:120]} if isinstance(x, (sqlite3.Error, OSError)) else {}      # les autres messages peuvent citer une donnée privée
            self.diary.add("system", "bad", "error", {"where": f.__name__, "what": type(x).__name__, **why})

    def noted(self):
        """Porte au journal ce qui a changé depuis le dernier passage : sources perdues ou revenues, envois refusés."""
        now = {k: s[1].retry.error for k, s in list(self.run.items())}
        for k, err in now.items():
            if err == self.was.get(k):
                continue
            if err:
                self.diary.add("source", "info" if k.startswith("machines:") else "bad", "down", {"name": self._label(k), "err": err})
            else:
                self.diary.add("source", "good", "up", {"name": self._label(k)})
        n, was = self.syslog.rejected, self.was.get("", 0)
        if n > was:
            self.diary.add("gateway", "warn", "sender", {"ip": self.syslog.rejected_from})
        self.was = {**now, "": n}

    def timeline(self, n=1000):
        """Le journal de l'outil, les ordres envoyés et les alertes, du plus récent au plus ancien."""
        state = lambda s: "info" if s in ("ok", "pending") else "warn" if s == "unknown" else "bad"
        row = lambda at, src, lvl, kind, d: {"at": int(at), "first": int(at), "src": src, "lvl": lvl, "kind": kind, "d": d, "n": 1}
        l = self.diary.list(n)
        l += [row(e["at"] * 1000, "service", "info" if e["ok"] else "bad", "deed", e) for e in self.deeds.list(n)]
        l += [row(e["at"] * 1000, "action", state(e["state"]), "action", {k: e.get(k) for k in ("kind", "who", "about", "state", "why", "auto")}) for e in self.actions.log()]
        l += [row(a["t"], "alert", a["sev"], a["kind"], {"kind": a["kind"], "sev": a["sev"], "dev": a["dev"], "data": a["data"], "end": a["end"]}) for a in self.store.alerts(300)]
        return sorted(l, key=lambda e: -e["at"])[:n]

    def _watcher(self):
        while not self.stop.wait(5):
            self._guard(self.watch)
            self._guard(self.noted)
            self._guard(self.auditor.weekly)

    def _closer(self):
        while not self.stop.wait(self.every):
            self._guard(self.actions.tick)
            self._guard(self.capture.tick)

    def _namer(self):
        """Demande au DNS local le nom des appareils que la passerelle ne sait pas nommer."""
        while not self.stop.wait(20):
            self._guard(self.named)

    def named(self):
        own = [urlsplit(self.conf[s]["url"]).hostname for s in ("adguard", "unifi") if self.conf[s]["enabled"]]
        self.dns.refresh([c["ip"] for c in self.raw_net()[0]["clients"] if c["ip"] and not c["name"]], [(h, 53) for h in dict.fromkeys(own) if h])

    def habits_check(self):
        self.threats.habits.check({c["id"]: c["ip"] for c in self.net()["clients"] if c["ip"]})

    def _slower(self):
        habit = time.time()
        while not self.stop.is_set():
            self.wake.wait(30)
            self.wake.clear()
            if not self.stop.is_set():
                self._guard(self.slow)
                if time.time() - habit >= 600:
                    habit = time.time()
                    self._guard(self.habits_check)
                self.stop.wait(1)

    # --- réglages à chaud ---
    @staticmethod
    def _switch(c):
        if c["version"] == "web":
            return WebSwitch(Client(address("http", c["host"], c["port"]), timeout=8, cap=1 << 20), c["password"], c["user"])
        return Switch(Agent(c["host"], c["port"], c["version"], c["community"], c["user"], c["auth"], c["password"]))

    def _make(self, name, c, on_pin=None, pin=None, period=None):
        if name == "outages":
            return Outages(c["apps"], c["pages"], self._apps_seen, fetch=self.fetch.get(name))
        if name == "intel":
            return Intel(c["key"], self.data, fetch=self.fetch.get(name), changed=self.threats.replay)
        if name == "mqtt":
            return Bridge(c, self._ha_facts, self._ha_tracked, self.notifier._lang, self.ha_turn, pin=c["pin"], on_pin=on_pin)
        k = {"fetch": self.fetch.get(name), "pin": c["pin"] if pin is None else pin, "on_pin": on_pin, "period": period}
        if name == "unifi":
            return Gateway(c["url"], c["key"], c["site"], **k)
        if name == "adguard":
            return AdGuard(c["url"], c["user"], c["password"], self.store, self.domains, threats=self.threats, **k)
        if name == "kuma":
            return Kuma(c["url"], c["key"], page=c["page"], **k)
        if name.startswith("proxmox"):
            return Proxmox(c["url"], c["token"], **k)
        if name.startswith("machines"):
            return Exporter(c["url"], **k)
        if name == "npm":
            return Npm(c["url"], c["user"], c["password"], **k)
        if name == "frp":
            return Frp(c["url"], c["user"], c["password"], **k)
        if name == "portainer":
            return Portainer(c["url"], c["key"], updates=c["updates"], **k)
        return HomeAssistant(c["url"], c["token"], c["gateway"], c["aps"], c["wifi"], **k)

    def reload(self, force=()):
        with self.lock:
            conf = self.conf
            self.store.keep, self.store.max_bytes = conf["keep"]["hours"] * 3600, conf["keep"]["mb"] << 20
            self.syslog.senders = set(conf.senders())
            for name in SOURCES + MODULES:
                c, old = conf[name], self.run.get(name)
                period = conf["refresh"].get(name)
                sig = dumps([{k: v for k, v in c.items() if k not in ("pin", "ok")}, period]) if c["enabled"] and c.get("url", True) and c.get("host", True) else None
                if old and old[0] == sig and name not in force:
                    continue
                if old:
                    if name == "mqtt":      # éteint ou parti ailleurs : les entités sont retirées de l'ancien courtier
                        old[1].retire = not sig or (c["host"], c["port"]) != (old[1].c["host"], old[1].c["port"])
                    old[2].set()
                    del self.run[name]
                    if name == "unifi":
                        self.isp = {"t": 0, "w": []}
                        self.isp_log.clear()
                    if name == "intel":
                        self.threats.intel = None
                if sig:
                    stop = threading.Event()
                    # une ancienne source qui finit son dernier appel ne doit plus rien écrire dans les réglages
                    self.run[name] = (sig, self._make(name, c, lambda v, n=name, s=stop: s.is_set() or conf.pin(n, v), period=period), stop)
                    if name == "intel":
                        self.threats.intel = self.run[name][1]
                    if self.started:
                        self._launch(name)
            many = {f"{kind}:{k}": c for kind in MULTI for k, c in conf[kind].items() if c["enabled"] and c["url"]}
            for name in {*many, *(n for n in self.run if n.partition(":")[0] in MULTI and ":" in n)}:
                c, old = many.get(name), self.run.get(name)
                sig = dumps({k: v for k, v in c.items() if k not in ("name", "pin")}) if c else None
                if old and old[0] == sig and name not in force:
                    continue
                if old:
                    old[2].set()
                    del self.run[name]
                if c:
                    stop = threading.Event()
                    self.run[name] = (sig, self._make(name, c, lambda v, n=name, s=stop: s.is_set() or conf.pin(n, v)), stop)
                    if self.started:
                        self._launch(name)
            want = {"switch:" + k: c for k, c in conf["switches"].items() if c["enabled"] and c["host"]}
            for name in {*want, *(n for n in self.run if n.startswith("switch:"))}:
                c, old = want.get(name), self.run.get(name)
                sig = dumps({k: v for k, v in c.items() if k != "name"}) if c else None
                if old and old[0] == sig:
                    continue
                if old:
                    old[2].set()
                    del self.run[name]
                if c:
                    self.run[name] = (sig, self._switch(c), threading.Event())
                    if self.started:
                        self._launch(name)
            self.cache_t = 0
        self.wake.set()

    def _launch(self, name):
        _, src, stop = self.run[name]
        threading.Thread(target=src.loop, args=(stop,), daemon=True).start()
        if name == "unifi":
            threading.Thread(target=self._isp, args=(src, stop), daemon=True).start()

    def _isp(self, src, stop):
        """Connexions Internet en direct, seulement quand quelqu'un regarde."""
        wait = 0
        while not stop.wait(wait or self.conf["refresh"]["isp"]):
            wait = 0
            if not self.streams:
                continue
            try:
                w = src.fast()
            except Exception:           # le grand relevé dit déjà pourquoi la passerelle ne répond pas
                wait = 10
                continue
            with self.lock:
                if w and not stop.is_set():
                    t = int(time.time() * 1000)
                    self.isp = {"t": t, "w": w}
                    self.isp_log.append([t, {x["id"]: [x["down"], x["upl"], x["lat"]] for x in w}])

    def set_geo(self, path):
        self.geo = self.syslog.geo = Geo(path)

    def get_geo(self):
        """Installe la base des pays, à la demande. L'ancienne reste en place si la nouvelle n'est pas lisible."""
        with self.geo_lock:
            day, err = datetime.date.today().replace(day=1), "invalid"
            tmp, path = os.path.join(self.data, "new-" + GEO), os.path.join(self.data, GEO)
            for d in (day, day - datetime.timedelta(1)):        # le fichier du mois paraît parfois avec un peu de retard
                try:
                    data = self.download(f"https://download.db-ip.com/free/dbip-country-lite-{d:%Y-%m}.csv.gz")
                    with open(tmp, "wb") as f:
                        f.write(data)
                    if Geo(tmp).active:
                        os.replace(tmp, path)
                        self.set_geo(path)
                        return {"ok": True}
                except (ValueError, EOFError, zlib.error, gzip.BadGzipFile):
                    err = "invalid"
                except OSError as x:
                    err = code(x)
            if os.path.exists(tmp):
                os.remove(tmp)
            return {"ok": False, "error": err}

    def update(self, patch, fetch=None):
        self.fetch.update(fetch or {})
        self.conf.update(patch)
        if not self.conf["packets"]["enabled"]:
            self.capture.clear()
        self.reload()

    def trust(self, name):
        """Accepte le nouveau certificat d'une source : il sera mémorisé au prochain contact."""
        self.conf.pin(name, "")
        self.reload((name,))

    # --- actions sur la passerelle ---
    def _write_key(self):
        """La clé de lecture suffit si son compte peut écrire ; une clé à part, si elle est saisie, passe avant."""
        a = self.conf["actions"]
        return a["key"] or ("" if a["retype"] else self.conf["unifi"]["key"])

    def _gate(self, force=False):
        """Passerelle en écriture. `force` : une fermeture promise a lieu même si les actions sont éteintes depuis."""
        u, a, key = self.conf["unifi"], self.conf["actions"], self._write_key()
        if not (u["enabled"] and u["url"] and key and (a["enabled"] or force)):
            raise Refus("off")
        if u["url"].startswith("https:") and not u["pin"]:
            raise Refus("cert")             # on n'écrit qu'à une passerelle déjà reconnue par la lecture
        return Gate(Client(u["url"].rstrip("/") + "/proxy/network", {"X-API-KEY": key, "Accept": "application/json"}, pin=u["pin"]), u["site"])

    def _rights(self):
        """Ce que la passerelle dit du compte de la clé d'écriture : « yes », « no » ou « unknown ». Rien n'est écrit pour le savoir."""
        u, key, now, old = self.conf["unifi"], self._write_key(), time.monotonic(), self.rights
        sig = u["url"], u["site"], u["pin"], key
        if old and old[0] == sig and now - old[1] < (300 if old[2] != "unknown" else 60):
            return old[2]
        try:
            v = self._gate(True).rights()
        except Exception:
            v = "unknown"
        self.rights = sig, now, v
        return v

    def honeypots(self):
        """(adresses pièges de la passerelle, erreur). En cas d'échec, les dernières connues restent évitées."""
        with self.traps_lock:
            src, now, old = self.source("unifi"), time.monotonic(), self.traps
            if not self.conf["unifi"]["enabled"]:
                return [], ""
            if src and old[0] is src and now - old[1] < (60 if old[3] else 600):
                return old[2], old[3]
            try:
                l, err = src.honeypots(), ""
            except Exception:
                l, err = old[2], "honeypot"
            self.traps = src, now, l, err
            return l, err

    def _vital(self):
        """Adresses dont dépend NetStat : les couper se confirme en connaissance de cause."""
        c = self.conf
        l = [(urlsplit(c[k]["url"]).hostname, n) for k, n in (("adguard", "AdGuard Home"), ("ha", "Home Assistant")) if c[k]["enabled"] and c[k]["url"]]
        return {h: n for h, n in l + [(s.get("host"), s.get("name") or "switch") for s in c["switches"].values() if s.get("enabled")] if h}

    def protect(self, patch, tok):
        """Réglages dont dépend l'écriture : seulement déverrouillé, et jamais au détriment d'une fermeture promise."""
        a, u = patch.get("actions"), patch.get("unifi")
        if a and not self.unlock.left(tok):
            raise Refus("locked")
        moves = isinstance(u, dict) and any(k in u and u[k] != self.conf["unifi"][k] for k in ("url", "enabled", "site"))
        moves = moves or isinstance(u, dict) and "key" in u and not u["key"] and not self.conf["actions"]["key"]
        if self.actions.pending() and (moves or isinstance(a, dict) and (a.get("enabled") is False or "key" in a and not a["key"])):
            raise Refus("pending")

    def control(self, tok=""):
        a, src, err, data = self.conf["actions"], self.source("unifi"), "", (None, None)
        with self.tables_lock:
            now, old = time.monotonic(), self.tables
            if old and old[0] is src and now - old[1] < 10:
                err, data = old[2]
            elif not src:
                err = "off"
            else:
                good = old[3] if old and old[0] is src else {}
                dhcp, err = self._table(good, "dhcp", lambda: dhcp_view(src.rest("networkconf"), src.rest("user"), src._get("sta", src.aside), src._get("device", src.aside)))
                rules, bad = self._table(good, "ports", lambda: self._rules(src))
                err, data = err or bad, (dhcp, rules)
                self.tables = src, now, (err, data), good
            rights = self._rights() if src and (data[0] or data[1]) else "unknown"
        return {"dhcp": data[0] and self._planned(data[0]), "ports": None if data[1] is None else ports_view(data[1][0], self.store.inbound(2000), self.actions.expires(), data[1][1]), "error": err,
                "log": self.actions.log(), "expires": self.actions.expires(),
                "act": {"enabled": a["enabled"], "key": bool(self._write_key()), "own": bool(a["key"]), "rights": rights, "code": bool(a["code"]), "left": self.unlock.left(tok), "pending": self.actions.pending()}}

    def _table(self, good, name, read):
        """Lit une table de la passerelle. Une erreur interne chez elle est passagère : on redemande, puis on garde cinq minutes la dernière lecture réussie."""
        for again in (True, False):
            try:
                v = read()
                good[name] = time.monotonic(), v
                return v, ""
            except Exception as x:
                hers = isinstance(x, HttpError) and x.status >= 500
                if hers and again:
                    time.sleep(self.pause)
                    continue
                t, v = good.get(name, (None, None))
                return (v, "") if hers and t is not None and time.monotonic() - t < 300 else (None, motif(x))

    def _rules(self, src):
        """Ouvertures, et les groupes d'adresses si l'une d'elles s'y limite."""
        rules, groups = src.rest("portforward"), []
        if any(r.get("src_limiting_type") == "firewall_group" or r.get("src_firewall_group_id") or r.get("src_firewallgroup_id") for r in rules):
            try:
                groups = src.rest("firewallgroup")
            except Exception:       # les ouvertures restent montrées, sans le détail des adresses
                pass
        return rules, groups

    def _planned(self, view):
        """Vue DHCP rapprochée du plan d'adressage ; un appareil absent garde le type que son nom laisse deviner."""
        types = {c["id"]: c["type"] for c in self.net()["clients"]}
        devs = self.conf["devices"]
        for r in (r for n in view["nets"] for r in n["rows"]):
            if not types.get(r["mac"]):
                types[r["mac"]] = kind(r, (devs.get(r["mac"]) or {}).get("type"))[0]
        return review(view, self.conf["plan"], types)

    def vpn(self):
        """Clients VPN de la passerelle ; liste vide avec le motif si elle ne permet pas de les lire."""
        try:
            return {**self.actions.vpn(), "error": ""}
        except Exception as x:
            return {"list": [], "on": {}, "error": x.motif if isinstance(x, Refus) else motif(x)}

    def logs(self):
        """Ce que la passerelle journalise, sans rien changer ; liste vide avec le motif si elle ne permet pas de le lire."""
        try:
            return {**self.actions.logs(), "error": ""}
        except Exception as x:
            why = x.motif if isinstance(x, Refus) else motif(x)
            return {"list": [], "server": "", "n": 0, "error": "writekey" if why == "auth" and self.conf["actions"]["key"] else why}

    def deny(self):
        """Liste noire validée et ce qu'il en reste à poser ; avec le motif si la passerelle ne répond pas."""
        out = {"on": bool(self.source("intel")), "error": ""}
        try:
            return {**self.actions.deny(), **out}
        except Exception as x:
            why, c = x.motif if isinstance(x, Refus) else motif(x), self.actions.denied
            return {"n": 0, "at": None, "err": "", "left": 0, "feeds": [], **c, **out, "error": "writekey" if why == "auth" and self.conf["actions"]["key"] else why}

    def feeds(self):
        """Adresses des listes de réputation allumées, sauf celles que l'utilisateur a jugées normales."""
        src, ok = self.source("intel"), []
        if not src:
            return {}
        for x in self.conf["intel"]["ok"]:
            try:
                ok.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                pass            # un nom de site : sans objet ici
        clear = lambda k: not any(n.version == m.version and n.overlaps(m) for n in [ipaddress.ip_network(k)] for m in ok)
        out = {i: [k for k, r in s["rows"].items() if r[0] in ("ip", "net") and (not ok or clear(k))] for i, s in list(src.st.items()) if src.on(i)}
        return {i: l for i, l in out.items() if l}

    def source(self, name):
        r = self.run.get(name)
        return r[1] if r else None

    def test(self, b):
        """Essaie une source avec les valeurs saisies, sans rien enregistrer."""
        name = b.get("src")
        if name == "switch":
            return self._test_switch(b)
        if name == "mqtt":
            return self._test_mqtt(b)
        if name == "monitor":
            return self._test_monitor(b)
        if name in self.conf["alerts"]["channels"]:
            if not self.notifier.ready(self.conf["alerts"]["channels"][name]):
                return {"ok": False, "error": "missing"}
            err = self.notifier.send(name, "test", "info", {}, False)
            return {"ok": not err, "error": err}
        if name not in SECRET and name != "machines":
            raise Bad("invalid", "src")
        saved = self.conf[name]
        if name in MULTI:
            saved = (saved.get(b["id"]) if isinstance(b.get("id"), str) else None) or {"url": "", "token": "", "pin": ""}
        c, field = dict(saved), SECRET.get(name)
        for k in ("url", "site", "user", "gateway", "page", field):
            if isinstance(b.get(k), str) and (k != field or b[k]) and k in c:
                c[k] = b[k].strip()
        try:
            c["url"] = _url(c["url"])
        except ValueError:
            raise Bad("invalid", name + ".url") from None
        if "page" in c:
            try:
                c["page"] = _page(c["page"])
            except ValueError:
                raise Bad("invalid", name + ".page") from None
        if not c["url"] or field and name not in ("adguard", "frp") and not c[field] and not c.get("page") or name == "npm" and not c["user"]:
            return {"ok": False, "error": "missing"}
        same = c["url"] == saved["url"]
        if not same and field and saved[field] and c[field] == saved[field] and not b.get(field):
            return {"ok": False, "error": "secret"}         # le secret enregistré ne part pas vers une autre adresse
        src = self._make(name, c, pin=c["pin"] if same else "")
        try:
            if name == "adguard":
                r = src.fetch("/control/status")
                info = {"version": str(r.get("version", ""))[:30], "running": bool(r.get("protection_enabled"))}
            elif name == "machines":
                src.poll()
                info = {k: src.net[k] for k in ("os", "host")}
            elif name in MODULES or name == "proxmox":
                src.poll()
                info = {k: len(v) if isinstance(v, list) else v for k, v in src.net.items() if k in ("monitors", "nodes", "guests", "hosts", "plus", "proxies", "envs")}
                if name == "portainer":
                    info["containers"] = sum(len(e["containers"]) for e in src.net["envs"])
                if p := src.net.get("page"):
                    info.update(groups=len(p["groups"]), page=p["error"])
            else:
                src.poll()
                n = src.net
                info = {"name": (n["gateway"] or {}).get("name", ""), "model": (n["gateway"] or {}).get("model", ""), "clients": len(n["clients"]),
                        "wans": len(n["wans"]), "aps": len(n["aps"])}
            return {"ok": True, "error": None, "info": info}
        except Exception as x:
            return {"ok": False, "error": code(x)}
        finally:
            if hasattr(src.fetch, "close"):
                src.fetch.close()

    def _test_monitor(self, b):
        """Une seule sonde avec les valeurs saisies, sans l'enregistrer."""
        if not b.get("target"):
            return {"ok": False, "error": "missing"}
        m = check("monitors", {k: v for k, v in b.items() if k != "src"})
        if aimed(m["target"]) in self.honeypots()[0]:
            return {"ok": False, "error": "honeypot"}
        ok, ms, why, days = probe(m)
        return {"ok": bool(ok), "error": None if ok else why, "info": {"ms": ms, "days": days}}

    def _test_mqtt(self, b):
        """Une connexion au courtier avec les valeurs saisies ; rien n'est publié."""
        old = self.conf["mqtt"]
        c = dict(old)
        for k in ("host", "port", "tls", "user", "password"):
            if k in b and not (k in ("user", "password") and b[k] == ""):
                try:
                    c[k] = SCHEMA["mqtt"][k](b[k])
                except (ValueError, TypeError):
                    raise Bad("invalid", "mqtt." + k) from None
        if not c["host"]:
            return {"ok": False, "error": "missing"}
        moved = (c["host"], c["port"]) != (old["host"], old["port"])
        if (moved or old["tls"] and not c["tls"]) and any(old[k] and not b.get(k) for k in ("user", "password")):
            return {"ok": False, "error": "secret"}         # même règle que pour les autres sources
        try:
            mqtt_probe(c, pin="" if moved else old["pin"])
        except Exception as x:
            return {"ok": False, "error": code(x)}
        return {"ok": True, "error": None, "info": {}}

    # --- Home Assistant : ce que le pont MQTT publie ---
    def _notify(self, kind, sev, data, resolved):
        """Une alerte part vers les messageries et, de son côté, vers Home Assistant."""
        self.notifier(kind, sev, data, resolved)
        if not resolved and kind not in ("weekly", "more", "test"):
            self.ha_last = kind, data
        ha = self.source("mqtt")
        if not ha:
            return
        more = {k: v for k, v in data.items() if isinstance(v, (str, int, float)) and k != "event_type"}
        more.update(severity=sev, text=text(kind, data, self.notifier._lang(), resolved))
        if kind == "new_dev":
            ha.event("new_device", "new", **more)
        elif kind == "wan_down":
            ha.event("outage", "up" if resolved else "down", **more)
        elif kind in THREATS and not resolved:
            ha.event("threat", kind, **more)
        ha.nudge()

    def _ha_facts(self):
        net, now, u = self.net(), time.time(), self.source("unifi")
        fresh = bool(u and u.net) and net["fresh"]
        wans = net["wans"] if fresh else []
        wan = next((w for w in wans if w.get("active")), None) or {}
        ups = [w["up"] for w in wans if w.get("up") is not None]
        rows, active, last = self.store.hours(), self.alerts.active(), self.ha_last
        ok, no = (sum(r[k] for r in rows if r["k"] == "dns" and r["h"] > now // 3600 - 24) for k in "ab")
        if now - self.ha_score[0] > 60 or now < self.ha_score[0]:       # le bilan complet coûte plus cher que le reste
            a = self.audit()
            self.ha_score = now, (a["score"], sum(a["kpi"]["open"].values()))
        score, problems = self.ha_score[1]
        flag = lambda x: "ON" if x else "OFF"
        return {"score": score, "problems": problems, "threats": self.threat_n,
                "devices": sum(1 for c in net["clients"] if c.get("on")) if fresh else None,
                "down": wan.get("down"), "up": wan.get("upl"), "latency": wan.get("lat"), "wan": wan.get("name"),
                "dns": ok + no, "dns_blocked": round(100 * no / (ok + no), 1) if ok + no else None,
                "last": text(*last, self.notifier._lang())[:250] if last else None, "version": VERSION,
                "internet": flag(any(ups)) if ups else None, "serious": flag(any(a["sev"] == "bad" for a in active)),
                "malware": flag(any(r["kind"] in MALWARE and not r["done"] for r in self.store.threats())),
                "firewall": flag(self.syslog.firewall or any(r["k"] == "fw" and r["h"] >= now // 3600 - 1 for r in rows))}

    def _ha_tracked(self):
        """Appareils dont la présence est publiée. Passerelle muette : présence inconnue, jamais « absent »."""
        want = {i: d for i, d in self.conf["devices"].items() if d.get("track")}
        if not want:
            return {}
        net, u = self.net(), self.source("unifi")
        fresh, by = bool(u and u.net) and net["fresh"], {}
        for c in net["clients"]:
            for i in (c["id"], c["ip"]):
                if i and (c.get("on") or i.lower() not in by):
                    by[i.lower()] = c
        out = {}
        for i, d in want.items():
            c = by.get(i.lower()) or {}
            out[slug(i)] = d.get("name") or c.get("name") or i, bool(c.get("on")) if fresh else None
        return out

    def _test_switch(self, b):
        """Une lecture du commutateur avec les valeurs saisies, complétées par celles déjà enregistrées."""
        old = self.conf["switches"].get(b["id"]) if isinstance(b.get("id"), str) else None
        if not (b.get("host") or old):
            return {"ok": False, "error": "missing"}
        c = check("switches", {**(old or {}), **{k: v for k, v in b.items() if k not in ("src", "id") and not (k in ("community", "password") and v == "")}})
        if not c[{"2c": "community", "3": "user", "web": "password"}[c["version"]]]:
            return {"ok": False, "error": "missing"}
        field = "community" if c["version"] == "2c" else "password"
        moved = old and ((c["host"], c["port"]) != (old["host"], old["port"]) or c["version"] == "web" != old["version"])
        if moved and old[field] and not b.get(field):
            return {"ok": False, "error": "secret"}         # même règle que pour les autres sources
        s = self._switch(c)
        try:
            s.poll()
        except Exception as x:
            return {"ok": False, "error": code(x)}
        finally:
            if c["version"] == "web":
                s.quit()        # ces switchs n'acceptent que quelques sessions
        n = s.net
        return {"ok": True, "error": None, "info": {"name": n["name"], "model": n["descr"][:80], "brand": n["brand"], "ports": len(n["ports"]),
                                                    "neigh": len(n["neigh"]), "fdb": len(n["fdb"]), "poe": any(p["poe"] is not None for p in n["ports"])}}

    # --- réseau : passerelle, appareils, connexions Internet ---
    def raw_net(self):
        """Dernier relevé : la passerelle en direct, sinon Home Assistant. Le second terme dit s'il est à jour."""
        for name in ("unifi", "ha"):
            s = self.source(name)
            if s and s.net:
                return s.net, s.retry.error is None
        return EMPTY, False

    def doors(self):
        """Ports trouvés ouverts par appareil, relus une fois par minute : ils aident à reconnaître son type."""
        now = time.monotonic()
        if now >= self.doors_at[0]:
            self.doors_at = now + 60, {i: d["open"] for i, d in self.store.checks().items() if d.get("open")}
        return self.doors_at[1]

    def net(self):
        n, fresh = self.raw_net()
        conf, ha = self.conf, self.source("ha")
        names, devs, dns = dict(ha.names) if ha else {}, conf["devices"], self.dns.all()
        origin = lambda d, c, ip: next(((x, o) for x, o in ((d.get("name"), "own"), (c.get("name"), "ucg"), (dns.get(ip), "dns"), (names.get(ip), "ha")) if x), ("", ""))
        clients, seen, doors = [], set(), self.doors()

        def typed(d):
            c = clients[-1] = sound(clients[-1])
            ports = doors.get(c["id"], ())
            c["type"], c["kind"] = kind(c, d.get("type"), ports)
            c = clients[-1] = agree(c)
            c["ask"], c["also"] = doubt(c, d.get("type"), ports)
        for c in n["clients"]:
            d = devs.get(c["id"]) or devs.get(c["ip"]) or {}
            seen |= {c["id"], c["ip"]}
            if c["ip"]:
                self.ips[c["id"]] = c["ip"]
            name, src = origin(d, c, c["ip"])
            clients.append({**c, "name": name, "from": src, "note": d.get("note") or c.get("note") or "", "note_ucg": c.get("note") or "", "hidden": d.get("hidden", False), "quiet": d.get("quiet", False), "lan": d.get("lan", False), "nocheck": d.get("nocheck", False), "on": True})
            typed(d)
            self.known[c["id"]] = clients[-1]["name"], c["ip"]
        used = {c["ip"] for c in clients}
        for i, d in devs.items():       # appareils réglés mais absents en ce moment
            if i not in seen:
                ip = i if self._is_ip(i) else self.ips.get(i, "")
                name, src = origin(d, {}, ip)
                clients.append({"id": i, "ip": "" if ip in used else ip, "name": name, "from": src, "note": d.get("note") or "", "note_ucg": "", "hidden": d.get("hidden", False), "quiet": d.get("quiet", False), "lan": d.get("lan", False), "nocheck": d.get("nocheck", False), "on": False})
                typed(d)
                clients[-1]["ask"] = ""      # absent : rien à juger, on attend son retour
        used = {c["ip"] for c in clients}
        wans, ifaces = [], {}
        known = {w["id"] for w in n["wans"]}
        for w in [*n["wans"], *({"id": i, "ifaces": [], "up": None, "active": None} for i, c in conf["wans"].items() if i not in known and c.get("iface"))]:
            c = conf["wans"].get(w["id"], {})
            l = [c["iface"]] if c.get("iface") else w["ifaces"]
            ifaces.update({i: w["id"] for i in l})
            wans.append({**w, "ifaces": l, "name": c.get("name") or f"ISP {w['id'][3:] or 1}", "cap_down": c.get("down") or None, "cap_up": c.get("up") or None})
        return {**n, "fresh": fresh, "clients": clients, "wans": wans, "ifaces": ifaces, "names": {i: x for i, x in names.items() if i not in used}}

    @staticmethod
    def _is_ip(s):
        try:
            return bool(ipaddress.ip_address(s))
        except ValueError:
            return False

    @staticmethod
    def _health(r):
        return {"on": bool(r), "error": r.retry.error if r else None, "last": int(r.retry.last * 1000) if r and r.retry.last else None}

    def _apps_seen(self):
        """Applications réellement jointes depuis 24 h → nombre d'appareils."""
        return {k: n for k, ok, _, n in self.store.tops("a", 86400, top=300) if ok}

    def _outages(self):
        """Lignes lues ; None tant que le module allumé n'a rien lu : les alertes gardent alors leur état."""
        r = self.source("outages")
        return [] if not r else r.net and [x for x in r.net["rows"]]

    def _intel(self):
        """Listes périmées ; None tant que le module allumé n'a rien lu."""
        r = self.source("intel")
        return [] if not r else None if r.net is None else r.stale()

    def modules(self):
        """Dernière lecture de chaque module allumé ; un module éteint n'apparaît pas."""
        return self._modules(lambda r: {"net": r.net})

    def _modules(self, more):
        """Kuma et NPM directement, puis « proxmox » et « machines » : un état par serveur."""
        d = {k: {**self._health(r), **more(r)} for k in MODULES if (r := self.source(k))}
        for kind in MULTI:
            if some := {k: {**self._health(r), "name": self._label(f"{kind}:{k}"), **({"host": urlsplit(c["url"]).hostname or ""} if kind == "machines" else {}), **more(r)}
                        for k, c in list(self.conf[kind].items()) if (r := self.source(f"{kind}:{k}"))}:
                d[kind] = some
        return d

    def _certs(self):
        """Certificats du proxy inverse qui servent à un domaine actif, en jours restants."""
        r, now = self.source("npm"), time.time()
        net = (r.net or {}) if r else {}
        return [{"id": f"npm:{kind}{h['id']}", "name": (h["domains"] or [f":{h.get('port', '?')}"])[0], "days": int((h["cert"]["end"] - now) // 86400),
                 "life": (h["cert"]["end"] - h["cert"]["start"]) / 86400 if h["cert"]["start"] else None}
                for k, kind in (("hosts", ""), ("redirects", "redirects:"), ("streams", "streams:")) for h in net.get(k, ()) if h["on"] and h["cert"] and h["cert"]["end"]]

    def status(self):
        s, src = self.syslog, {}
        for name in SOURCES:
            src[name] = self._health(self.source(name))
        sw = {k: self._health(self.source("switch:" + k)) for k in self.conf["switches"]}
        return {"sources": src, "switches": sw, "modules": self._modules(lambda r: {}), "alerts": self.alerts.active(), "wall": self.alerts.wall(), "threats": self.threat_n, "disk": bool(self.store.error), "geo": self.geo.active, "seq": self.conf.seq, "version": VERSION,
                "events": dict(s.api), "syslog": {"on": bool(s.senders), "last": int(s.last_event) * 1000 if s.last_event and s.last_event < 1e11 else s.last_event, "heard": bool(s.received),
                           "rejected": s.rejected_from, "skew": bool(s.skew), "dropped": s.dropped, "unknown": s.unknown, "firewall": bool(s.firewall)}}

    def topo(self, net):
        """Arbre du réseau : la passerelle, ce que disent les commutateurs, puis les corrections faites à la main."""
        sw = {}
        for k, c in self.conf["switches"].items():
            if r := self.source("switch:" + k):
                sw[k] = {"name": c["name"], "host": c["host"], "error": r.retry.error, "net": r.net or {}}
        return build(net, sw, self.conf["topo"])

    def parts(self):
        """Parties de la page, calculées et mises en forme une fois pour tous les écrans ouverts."""
        with self.lock:
            now = time.monotonic()
            if now - self.cache_t >= .9 or not self.cache:
                net = self.net()
                hide = {c["ip"] for c in net["clients"] if (c["hidden"] or c["quiet"]) and c["ip"]}
                pan = self.store.panels(hide, limit=self.limits_v)
                pan["cc"] = {i: c for k in ("att", "dst") for i, *_ in pan[k] if (c := self.geo.get(i))}
                for k, v in (("net", net), ("isp", self.isp), ("panels", pan), ("status", self.status()), ("slow", self.slow_data), ("topo", self.topo(net))):
                    s = dumps(v)
                    if self.cache.get(k, (0, None))[1] != s:
                        self.cache[k] = (self.cache.get(k, (0,))[0] + 1, s)
                self.cache_t = now
            return dict(self.cache)

    def limits(self):
        """Pays acceptés ou refusés en entrée par la passerelle, relus toutes les dix minutes ; en cas d'échec, la dernière réponse reste."""
        now = time.monotonic()
        if now >= self.limits_t:
            self.limits_t = now + 60        # échec : nouvel essai dans une minute
            try:
                g = self.actions.region()
                self.limits_v = {k: g[k] for k in ("allow", "countries")} if g["on"] and g["in"] else {"allow": False, "countries": []}      # rien n'est restreint, ce n'est pas « inconnu »
                self.limits_t = now + 600
            except Exception:
                pass        # sans clé d'écriture ou si la passerelle ne répond pas : la page n'affirme rien de plus
        return self.limits_v

    def slow(self):
        """Lectures longues de l'historique, hors du chemin de l'affichage."""
        net = self.net()["clients"]
        lan, hide = {c["ip"]: c for c in net if c["lan"] and c["ip"]}, {c["ip"] for c in net if (c["hidden"] or c["quiet"]) and c["ip"]}
        out = {"outgoing": self.store.outgoing(lan), "geo": self.limits()}
        for r in out["outgoing"]:
            if not r["b"]:
                self.last_seen[lan[r["ip"]]["id"]] = r["t"]
        if self.streams or not self.slow_data.get("hours"):
            out.update(hours=[[r["h"], r["k"], r["a"], r["b"]] for r in self.store.hours()], opened=self.store.opened(), used=self.store.used() >> 20,
                       inbound=[{**r, "cc": r["cc"] or self.geo.get(r["src"])} for r in self.store.inbound(200) if r["dst"] not in hide], volume=self.store.volume(7))
            self.slow_data, self.slow_t = out, time.monotonic()
        else:
            self.slow_data = {**self.slow_data, **out}

    def _label(self, k):
        if k in LABEL:
            return LABEL[k]
        kind, _, k = k.partition(":")
        if kind in MULTI:
            c = self.conf[kind].get(k) or {}
            return c.get("name") or urlsplit(c.get("url") or "").hostname or k
        c = self.conf["switches"].get(k) or {}
        return c.get("name") or c.get("host") or k

    def watch(self):
        """Mesures et alertes, toutes les 5 secondes, même sans écran ouvert."""
        n, now = self.net(), time.time()
        ok = n["fresh"]
        src = self.source("unifi") or self.source("ha")
        if ok and src and src.retry.last != self.measured:
            self.measured = src.retry.last
            self.store.measure(measures({**n, "gateway": n["gateway"] or {}}))
            self.store.volume_add(self.meter.feed(n["clients"], now))
        new = set(self.store.first_seen([c["id"] for c in n["clients"] if c["on"]])) if ok else ()
        out = []
        for c in n["clients"]:
            t = self.last_seen.get(c["id"], 0)
            if c["lan"] and t > self.out_seen.get(c["id"], self.t0 * 1000):
                self.out_seen[c["id"]] = t
                out.append({"id": c["id"], "name": c["name"] or c["ip"]})
        found, names = self._found(), self.names()
        k0 = int(now // 5) - 12
        burst = sum(v[1] for k, w in self.store.bins().items() if int(k) >= k0 for s, v in w.items() if s != "dns")
        self.alerts.check({
            "wans": n["wans"] if ok and n["wans"] else None, "aps": n["aps"] + n["switches"] if ok else None, "gateway": n["gateway"] if ok else None,
            "new": [{"id": c["id"], "name": c["name"] or c.get("oui") or c["id"], "ip": c["ip"]} for c in n["clients"] if c["id"] in new],
            "lan_out": out, "burst": burst, "silent": now - max(self.syslog.last or 0, self.t0) if self.syslog.senders else 0,
            "sources": {self._label(k): s[1].retry.error for k, s in list(self.run.items()) if not k.startswith("machines:")},        # un PC éteint n'est pas une panne
            "monitors": {"down": self.monitors.down(), "certs": self.monitors.certs() + self._certs()},
            "outages": self._outages(), "intel": self._intel(),
            "threats": [{**r, "name": names.get(r["src"])} for r in found], "disk": bool(self.store.error)})

    def _found(self):
        """Détections locales : seuils et appareils admis relus à chaque passage."""
        t = self.threats
        for k in t.limits:
            t.limits[k] = max(2, int(self.alerts.rule(k)["value"] or t.limits[k]))
        t.trust, t.normal = set(self.conf["alerts"]["normal"]), set(self.conf["intel"]["ok"])
        if time.monotonic() >= self.wanted_at:
            self.wanted_at = time.monotonic() + 600
            src = self.source("unifi")
            try:
                t.expose(forwarded(src.rest("portforward")) if src else ())
            except Exception:                   # passerelle muette : on garde les ports déjà connus
                pass
        found = t.take()
        self.threat_n = self.store.threat_count()
        return found

    def audit(self):
        """Bilan de sécurité, calculé à la demande sur les dernières 24 heures."""
        net, c, rows = self.net(), self.conf, self.store.threats()
        names, act = self.names(), c["actions"]
        try:
            geo, why = self.actions.region(), ""
        except Exception as x:
            geo, why = None, x.motif if isinstance(x, Refus) else "error"      # le bilan reste lisible sans elle, et dit pourquoi
        now, checks, l = time.time(), self.store.checks(), net["clients"]
        gate = checks.get(GATE) or {}
        wall = bool(self.syslog.firewall) or any(r["k"] == "fw" and r["h"] >= now // 3600 - 1 for r in self.store.hours())      # le compteur repart de zéro à chaque démarrage
        f = {"heard": bool(self.syslog.received), "firewall": wall, "wait": not wall and now - self.t0 < WARM,
             "upnp": {"ip": gate["upnp"]} if gate.get("upnp") and now - gate["t"] < WEEK else None,
             "local": local(checks, [c for c in l if not c["nocheck"]], now) + mixed(l) + shipped(l), "exposed": self.store.exposed(), "opened": self.store.opened(),
             "threats": {s: sum(r["sev"] == s and not r["done"] for r in rows) for s in ("bad", "warn")}, "certs": self._certs(),
             "updates": [d["name"] for d in (net.get("gateway") or {}, *(net.get("aps") or ()), *(net.get("switches") or ())) if d.get("update")], "write": bool(act["enabled"] and act["key"]), "code": bool(act["code"]),
             "plain": [k for k in ("unifi", "adguard", "npm", "kuma", "ha", "frp", "portainer") if c[k]["enabled"] and str(c[k]["url"]).lower().startswith("http://")]
                      + [s["name"] or s["host"] for s in c["switches"].values() if s["enabled"] and s["version"] == "web"],
             "community": [s["name"] or s["host"] for s in c["switches"].values() if s["enabled"] and s["version"] == "2c"]}
        l, inb = accept(findings(f), self.store.findings()), [{**r, "cc": r["cc"] or self.geo.get(r["src"]) or ""} for r in self.store.inbound(5000)]
        return {"find": l, "score": score(l, f), "kpi": self.auditor.kpi(l, checks, net["clients"], rows), "run": self.auditor.state(checks), "doors": doors(inb, geo, f["firewall"]), "geo": geo, "geo_why": why, "hosts": self.hosts({i for x in l for i in (x.get("ip"), x.get("peer")) if i}, names)}

    def threat_rows(self):
        names, rows = self.names(), self.store.threats()
        ips = {i for r in rows for i in (r["src"], r["data"].get("dst")) if i}
        hosts, mine = self.hosts(ips, names), {c["ip"] for c in self.net()["clients"]}
        for r in rows:
            r["noise"] = calm(r, lambda ip: home(ip) or ip in mine)
        rows = [r for r in rows if not r["noise"] or r["last"] >= (time.time() - WEEK) * 1000]      # au-delà d'une semaine, le bruit n'apprend plus rien
        return {"rows": rows, "hosts": hosts, "noise": digest([r for r in rows if r["noise"]], hosts), "show": self.conf["alerts"]["noise"], "normal": [{"ip": i, "name": names.get(i, "")} for i in self.conf["alerts"]["normal"]],
                "ok": self.conf["intel"]["ok"], "inbound": self.threats.inbound, "on": bool(self.source("intel"))}

    # --- lecture ---
    def message(self, v, seen, bins):
        """Ce qui a changé depuis la version v ; seen et bins retiennent ce que cet écran a déjà reçu."""
        out = []
        rows = None
        if v is not None:
            v, rows = self.store.since(v)
        if rows is None:
            v, rows = self.store.snapshot(200)
            out.append('"reset":true')
            seen.clear()
            bins.clear()
        elif len(rows) > SAMPLE:
            out.append(f'"omitted":{len(rows) - SAMPLE}')
            keep = sorted(range(len(rows)), key=lambda i: (rows[i]["b"], i))[-SAMPLE:]     # les refus d'abord, puis les plus récents
            rows = [rows[i] for i in sorted(keep)]
        if rows:
            out.append('"rows":' + dumps(rows))
        elif out:
            out.append('"rows":[]')
        b = self.store.bins()
        diff = {k: x for k, x in b.items() if bins.get(k) != x}
        if diff or not bins:
            out.append('"bins":' + dumps(diff))
        bins.clear()
        bins.update(b)
        parts = self.parts()
        if "isp" not in seen:
            with self.lock:
                out.append('"isph":' + dumps(list(self.isp_log)))
        for k, (n, s) in parts.items():
            if seen.get(k) != n:
                seen[k] = n
                out.append(f'"{k}":{s}')
        if out:
            out.append(f'"now":{int(time.time() * 1000)}')
        return v, "{" + ",".join(out) + "}" if out else ""

    def search(self, p, limit):
        g = lambda k: p.get(k, [""])[0][:200]
        net = self.net()
        byid = {c["id"]: c["ip"] for c in net["clients"]}
        dev = [byid.get(d.lower(), d) for d in g("dev").split(",") if d]
        q, wan = g("q").strip(), ()
        if g("wan"):
            wan = [i for i, w in net["ifaces"].items() if w == g("wan")] or ["?"]
        names = {**net["names"], **{c["ip"]: c["name"] for c in net["clients"] if c["ip"]}}
        find = lambda v: [i for i, x in names.items() if v and v.lower() in x.lower()]
        ips = find(q)
        hide = () if g("hidden") == "1" else {c["ip"] for c in net["clients"] if (c["hidden"] or c["quiet"]) and c["ip"]} - set(dev)
        more = {}
        for k, name, ok in (("app", "app", APPS.__contains__), ("type", "talk", TALKS.__contains__), ("cc", "cc", re.compile(r"[A-Za-z]{2}").fullmatch), ("pr", "pr", re.compile(r"[A-Za-z0-9-]{1,12}").fullmatch),
                            ("risk", "risk", re.compile(r"[1-3]{1,3}").fullmatch)):
            if g(k):
                if not ok(g(k)):
                    raise Bad("invalid", k)
                more[name] = g(k)
        for k, lo, hi in (("port", 1, 65535), ("since", 60, 35 * 86400)):
            if g(k):
                if not re.fullmatch(r"[0-9]{1,7}", g(k)) or not lo <= int(g(k)) <= hi:
                    raise Bad("invalid", k)
                more[k] = int(g(k))
        for k in ("src", "dst", "rule"):
            if v := g(k).strip():
                more |= {k: v} if k == "rule" else {k: v, k + "ips": find(v)}
        return self.store.search(q, {"0": 0, "1": 1}.get(g("b")), g("s"), dev, ips, limit, wan, hide, **more), names

    def _flows(self, seconds):
        """Volumes par application donnés par la passerelle, gardés cinq minutes ; None si elle ne les donne pas."""
        src = self.source("unifi")
        if not src:
            return None
        with self.flow_lock:
            t, who, got = self.flows.get(seconds, (0, None, None))
            if who is not src or time.time() - t > (300 if got else 3600):
                now = time.time()
                got = src.traffic((now - seconds) * 1000, now * 1000)
                self.flows[seconds] = now, src, got
            return got

    @staticmethod
    def _app(name):
        return BRANDS.get(re.sub(r"[^a-z0-9]", "", name.lower()), "")

    def usage(self, s):
        net, st = self.net(), self.store
        by = {c["id"]: c for c in net["clients"]}
        off = {c["id"] for c in net["clients"] if c["hidden"]}
        hide = {c["ip"] for c in net["clients"] if c["hidden"] and c["ip"]}
        apps, out = st.main("a", s), []
        for i, (rx, tx) in st.volumes(s).items():
            if i not in off:
                name, ip = (by[i]["name"], by[i]["ip"]) if i in by else self.known.get(i, ("", ""))
                out.append({"id": i, "name": name, "ip": ip, "rx": rx, "tx": tx, "apps": apps.get(ip, [])})
        out.sort(key=lambda d: -d["rx"] - d["tx"])
        flows, traffic = self._flows(s), None
        if flows:
            total, one = {}, lambda d: [[self._app(n), n, v] for n, v in sorted(d.items(), key=lambda x: -x[1])]
            for i, d in flows.items():
                if i not in off:
                    for n, v in d.items():
                        c = total.setdefault(n, [0, 0])
                        c[0] += v
                        c[1] += 1
            traffic = {"apps": [[self._app(n), n, v, k] for n, (v, k) in sorted(total.items(), key=lambda x: -x[1][0])[:40]], "by": {i: one(d)[:8] for i, d in flows.items() if i not in off}}
        return {"since": st.volume_since(), "total": [sum(d["rx"] for d in out), sum(d["tx"] for d in out)], "devices": out[:300], "series": st.volume_series("", s, 96, off),
                "apps": st.tops("a", s, hide=hide), "types": st.tops("y", s, hide=hide), "countries": st.tops("c", s, hide=hide),
                "dests": [[*r, app_of(r[0])] for r in st.tops("d", s, hide=hide)], "counted": {k: st.roll_since(k) for k in "aycd"}, "traffic": traffic}

    def country(self, cc, s):
        return self.store.country(cc.upper(), s, {c["ip"] for c in self.net()["clients"] if c["hidden"] and c["ip"]})

    def device(self, ips):
        st, net = self.store, self.net()
        i = next((c["id"] for c in net["clients"] if c["ip"] in ips), "")
        out = {**st.device(ips), "apps": st.tops("a", 86400, ips, top=12), "types": st.tops("y", 86400, ips), "countries": st.tops("c", 86400, ips, top=16)}
        if i:
            out |= {"vol": {str(s): st.volumes(s).get(i, [0, 0]) for s in SPANS}, "since": st.volume_since(), "series": st.volume_series(i, 86400, 72)}
            if f := (self._flows(86400) or {}).get(i):
                out["traffic"] = [[self._app(n), n, v] for n, v in sorted(f.items(), key=lambda x: -x[1])[:12]]
        return out

    def names(self):
        """Nom connu de chaque adresse locale."""
        return {c["ip"]: c.get("name") or "" for c in self.net()["clients"] if c.get("ip")}

    def hosts(self, ips, names):
        return {i: {"name": names.get(i, ""), "cc": self.geo.get(i) or ""} for i in ips if i}


REFUSED = {"empty": 404, "format": 400, "size": 413, "space": 507, "expired": 403, "busy": 409}


class Handler(BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version, timeout = "HTTP/1.1", "NetStat", "", 30
    app: App

    def log_message(self, *_):
        pass

    # --- réponses ---
    def _heads(self, kind, cache="no-store"):
        text = kind.startswith("text/") or kind.endswith("json")
        for k, v in (("Content-Type", kind + ("; charset=utf-8" if text else "")), ("Cache-Control", cache), ("Content-Security-Policy", CSP),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY")):
            self.send_header(k, v)

    def _send(self, status, body=b"", kind="application/json", head=(), cache="no-store"):
        if not isinstance(body, bytes):
            body = dumps(body).encode()
            if len(body) > 2000 and self._gzip():
                body, head = gzip.compress(body, 5), [*head, ("Content-Encoding", "gzip")]
        self.send_response(status)
        self._heads(kind, cache)
        for k, v in head:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _gzip(self):
        return "gzip" in self.headers.get("Accept-Encoding", "")

    # --- contrôles d'accès ---
    def _host(self):
        """Sans mot de passe, seule une adresse IP ou un nom déclaré est accepté : un site piégé ne peut pas se faire passer pour la page."""
        if self.app.auth.mode == "password":
            return True
        try:
            h = urlsplit("//" + self.headers.get("Host", "")).hostname or ""
            if h == "localhost" or h in [x.lower() for x in self.app.conf["hosts"]]:
                return True
            return bool(ipaddress.ip_address(h))
        except ValueError:
            return False

    def _read(self, name):
        try:
            c = SimpleCookie(self.headers.get("Cookie", "")).get(name)
        except CookieError:
            return ""
        return c.value if c else ""

    def _ok(self):
        a = self.app.auth
        return a.mode == "open" or a.valid(self._read("netstat"))

    def _cookie(self, tok, age=SESSION, name="netstat"):
        safe = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return [("Set-Cookie", f"{name}={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{safe}")]

    # --- lecture ---
    def do_GET(self):
        try:
            self._get()
        except (BrokenPipeError, ConnectionError, TimeoutError):
            self.close_connection = True
        except (Refus, No) as x:
            self._refused(x)
        except (ValueError, KeyError):
            self._send(400, {"error": "invalid"})
        except OSError:
            self._send(500, {"error": "disk"})
        except sqlite3.Error:
            self._send(503, {"error": "busy"})

    def _get(self):
        app, u = self.app, urlsplit(self.path)
        if u.path == "/healthz":
            return self._send(200, {"ok": True})
        if not self._host():
            return self._send(403, {"error": "host"})
        f = app.files.get("/" if re.fullmatch(r"/v/[a-z0-9][a-z0-9-]{0,39}", u.path) else u.path)
        if f:
            kind, raw, small, tag = f
            if self.headers.get("If-None-Match") == tag:
                return self._send(304, head=[("ETag", tag)], kind=kind, cache="no-cache")
            z = self._gzip() and len(small) < len(raw)
            return self._send(200, small if z else raw, kind, [("ETag", tag), ("Vary", "Accept-Encoding")] + ([("Content-Encoding", "gzip")] if z else []), "no-cache")
        if u.path == "/api/boot":
            mode = app.auth.mode
            return self._send(200, {"need": "setup" if not mode or mode == "open" and not app.conf["setup"] else "" if self._ok() else "login", "mode": mode, "lang": app.conf["lang"],
                                    "theme": app.conf["theme"], "version": VERSION, "apps": APPS, "status": STATUS_PAGES})
        if not u.path.startswith("/api/"):
            return self._send(404, {"error": "not_found"})
        if not self._ok():
            return self._send(401, {"error": "login"})
        p = parse_qs(u.query)
        num = lambda k, d, lo, hi: max(lo, min(hi, int(p.get(k, [d])[0])))
        if u.path == "/api/stream":
            return self._stream(num("every", app.conf["refresh"]["ui"], 1, 60))
        if u.path == "/api/search":
            return self._send(200, app.search(p, num("limit", 300, 1, 1000))[0])
        if u.path == "/api/export.csv":
            return self._csv(*app.search(p, 20000))
        if u.path == "/api/scan":
            return self._send(200, app.scan.state({c["ip"]: (c["name"], c["id"]) for c in app.net()["clients"] if c["ip"]}))
        if u.path == "/api/detect":
            return self._send(200, app.detect.state())
        if u.path == "/api/tool":
            return self._send(200, app.tools.state())
        if u.path == "/api/speed":
            return self._down()
        if u.path == "/api/control":
            return self._send(200, app.control(self._read("netstat_act")))
        if u.path == "/api/logs":
            return self._send(200, app.logs())
        if u.path == "/api/deny":
            return self._send(200, app.deny())
        if u.path == "/api/vpn":
            return self._send(200, app.vpn())
        if u.path == "/api/settings":
            return self._send(200, {"conf": app.conf.public(), "rules": app.alerts.rules(), "errors": app.notifier.errors, "syslog_port": app.sysport})
        if u.path == "/api/series":
            keys = [k for k in p.get("k", [""])[0].split(",") if re.fullmatch(r"[a-z]{2,10}(:WAN[2-8]?)?|apn:[0-9a-f:]{17}|ap[uir]:[0-9a-f:]{17}:[0-9a-z.]{1,3}", k)][:16]
            s, n = num("s", 3600, 300, 35 * 86400), num("n", 120, 10, 500)
            return self._send(200, {k: app.store.series(k, s, n) for k in keys})
        if m := re.fullmatch(r"/api/img/(dev|asn)/([0-9]{1,10})\.png", u.path):
            d = app.images.get(*m.groups()) if app.conf["unifi"]["images"] else None
            return self._send(200, d, "image/png", cache="private, max-age=604800") if d else self._send(404, {"error": "not_found"}, cache="private, max-age=600")
        if u.path == "/api/usage":
            s = num("s", 86400, 0, 10 ** 7)
            return self._send(200, app.usage(s)) if s in SPANS else self._send(400, {"error": "invalid", "field": "s"})
        if u.path == "/api/country":
            cc, s = p.get("cc", [""])[0], num("s", 86400, 0, 10 ** 7)
            if not re.fullmatch(r"[A-Za-z]{2}", cc) or s not in SPANS:
                return self._send(400, {"error": "invalid", "field": "s" if s not in SPANS else "cc"})
            r = app.country(cc, s)
            return self._send(200, r) if r else self._send(503, {"error": "slow"})
        if u.path == "/api/dns":
            src, net = app.run.get("adguard"), app.net()
            if not src:
                return self._send(200, {"on": False})
            hide = {c["ip"] for c in net["clients"] if (c["hidden"] or c["quiet"]) and c["ip"]}     # comme la carte
            return self._send(200, {"on": True, **src[1].times.report(hide), "about": src[1].about(), "reach": reach(app.conf["adguard"]["url"])})
        if u.path == "/api/diary":
            if p.get("raw", [""])[0] != "1":
                return self._send(200, {"rows": app.timeline()})
            s = app.syslog
            return self._send(200, {"lines": s.lines(), "gateway": {k: getattr(s, k) for k in ("received", "unknown", "rejected", "rejected_from", "dropped", "last")}})
        if u.path == "/api/alerts":
            return self._send(200, {"rows": app.alerts.incidents()})
        if u.path == "/api/threats":
            return self._send(200, app.threat_rows())
        if u.path == "/api/audit":
            return self._send(200, app.audit())
        if u.path == "/api/opened":
            return self._send(200, app.auditor.opened())
        if u.path == "/api/check":
            return self._send(200, {"run": app.auditor.checks.state(), "check": app.store.checks().get(p.get("id", [""])[0])})
        if u.path == "/api/modules":
            deeds = app.deeds.list()
            return self._send(200, {**app.modules(), **({"deeds": deeds} if deeds else {})})
        if u.path == "/api/capture" or u.path.startswith("/api/capture/"):
            return self._capture(u.path[13:], p, num)
        if u.path == "/api/monitors":
            return self._send(200, {"rows": app.monitors.state(), "troubles": app.monitors.troubles(24)})
        if u.path == "/api/monitor":
            r = app.monitors.detail(p.get("id", [""])[0], num("h", 24, 1, 2160))
            return self._send(200, r) if r else self._send(404, {"error": "not_found"})
        if u.path == "/api/device":
            ips = [i for i in p.get("ip", [""])[0].split(",") if App._is_ip(i)][:8]
            return self._send(200, app.device(ips)) if ips else self._send(400, {"error": "invalid", "field": "ip"})
        self._send(404, {"error": "not_found"})

    # --- captures réseau ---
    def _refused(self, x):
        why = x.args[0] if isinstance(x, No) else x.motif
        self._send(REFUSED[why] if isinstance(x, No) else 403 if why == "locked" else 409, {"error": why})

    def _may(self):
        """Le contenu du réseau ne se lit qu'avec le code d'action, même quand les actions UniFi sont éteintes."""
        if not self.app.conf["packets"]["enabled"]:
            raise Refus("off")
        if not self.app.unlock.left(self._read("netstat_act")):
            raise Refus("locked")

    def _capture(self, what, p, num):
        self._may()
        app, cap = self.app, self.app.capture
        q = p.get("q", [""])[0][:500]
        if what == "":
            return self._send(200, cap.state())
        if what == "file":
            return self._export(cap.path(), cap.state())
        if what == "packet":
            return self._send(200, cap.packet(int(p["n"][0])))
        names = app.names()
        label = lambda ip: names.get(ip, "")
        if what == "list":
            r = cap.list(q, num("start", 0, -1000, 10 ** 9), num("n", 100, 1, 500), int(p["at"][0]) if "at" in p else None, int(p["flow"][0]) if "flow" in p else None, label)
            ips = {x[k] for x in r["rows"] for k in ("src", "dst")}
        elif what == "flows":
            r = cap.flows(q, label)
            ips = {x[k] for x in r["rows"] + r["points"] for k in ("a", "b")}
        elif what == "follow":
            r = cap.follow(int(p["id"][0]))
            ips = {r["flow"]["a"], r["flow"]["b"]}
        else:
            return self._send(404, {"error": "not_found"})
        self._send(200, r | {"hosts": app.hosts(ips, names)})

    def _export(self, path, s):
        with open(path, "rb") as f:
            left = s["size"]
            self.send_response(200)
            self._heads("application/vnd.tcpdump.pcap")
            name = time.strftime("netstat-%Y%m%d-%H%M%S", time.localtime(s["t0"] / 1e6 if s["t0"] < 4e15 else 0))
            self.send_header("Content-Disposition", f'attachment; filename="{name}.{s["fmt"] or "pcap"}"')
            self.send_header("Content-Length", str(left))
            self.end_headers()
            while left and (d := f.read(min(left, 65536))):
                self.wfile.write(d)
                left -= len(d)
            if left:
                self.close_connection = True

    def _drain(self):
        """Refus d'un envoi : la réponse part, puis on laisse l'expéditeur la lire avant de couper."""
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(.5)
            end = time.monotonic() + 2
            while time.monotonic() < end and self.connection.recv(65536):
                pass
        except OSError:
            pass

    def _open(self):
        """Fichier de capture envoyé par la page, lu au fil de l'eau."""
        size, origin = self.headers.get("Content-Length", ""), self.headers.get("Origin")
        read = False
        try:
            if not self._host() or self.headers.get("X-NetStat") != "1" or origin and urlsplit(origin).netloc != self.headers.get("Host"):
                return self._send(403, {"error": "host"})
            if not self._ok():
                return self._send(401, {"error": "login"})
            self._may()
            if not size.isdigit() or len(size) > 12:
                return self._send(411, {"error": "size"})
            self.app.capture.open(self.rfile.read1, int(size), self.headers.get("X-Cut") == "1", unquote(self.headers.get("X-Name", "")[:400]))
            read = True
            self._send(200, self.app.capture.state())
        except (Refus, No) as x:
            self._refused(x)
        finally:
            if not read:
                self._drain()

    def _down(self):
        """Essai de débit vers le navigateur : des octets sans intérêt pendant quelques secondes."""
        app = self.app
        if not app.speeding.acquire(blocking=False):
            return self._send(409, {"error": "busy"})
        try:
            self.close_connection = True
            self.send_response(200)
            self._heads("application/octet-stream", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            d, end = os.urandom(1 << 18), time.monotonic() + app.speed
            while time.monotonic() < end and not app.stop.is_set():
                self.wfile.write(d)
        finally:
            app.speeding.release()

    def _up(self):
        """Essai de débit depuis le navigateur : lu et jeté, rien n'est gardé."""
        app, size, origin, held = self.app, self.headers.get("Content-Length", ""), self.headers.get("Origin"), False
        left = -1
        try:
            if not self._host() or self.headers.get("X-NetStat") != "1" or origin and urlsplit(origin).netloc != self.headers.get("Host"):
                return self._send(403, {"error": "host"})
            if not self._ok():
                return self._send(401, {"error": "login"})
            if not size.isdigit() or len(size) > 12 or int(size) > SPEED:
                return self._send(413 if size.isdigit() else 411, {"error": "size"})
            held = app.speeding.acquire(blocking=False)
            if not held:
                return self._send(409, {"error": "busy"})
            room, left, t = memoryview(bytearray(1 << 18)), int(size), time.perf_counter()
            while left and time.perf_counter() - t < 30 and (n := self.rfile.readinto(room[:min(left, len(room))])):
                left -= n
            self._send(200, {"bytes": int(size) - left, "secs": time.perf_counter() - t})
        finally:
            if held:
                app.speeding.release()
            if left:
                self._drain()

    def do_PUT(self):
        try:
            self._receive()
        except (Refus, No) as x:
            self._refused(x)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass
        except OSError:
            self._send(500, {"error": "disk"})
        self._drain()

    def _receive(self):
        """Flux envoyé par la commande préparée dans la page : le jeton suffit, il ne sert qu'une fois."""
        cap, sock = self.app.capture, self.connection
        if urlsplit(self.path).path != "/api/capture/in":
            return self._send(404, {"error": "not_found"})
        if not self.app.conf["packets"]["enabled"]:
            raise Refus("off")
        if not self._host():
            return self._send(403, {"error": "host"})
        run, why = cap.accept(self.headers.get("X-Capture", "")), "lost"
        self.close_connection = True
        try:
            for d in self._chunks(lambda: cap.taking(run)):
                if not d:
                    why = "end"
                elif not cap.feed(d, run):
                    break
        except (OSError, ValueError):
            pass
        finally:
            cap.finish(why, run)
        sock.settimeout(10)
        self._send(200, {"ok": True})

    def _raw(self, alive):
        """Octets reçus au fil de l'eau ; s'arrête si l'expéditeur part ou si la page met fin à la capture.
        Un réseau calme n'envoie rien pendant longtemps : on regarde donc régulièrement si elle est voulue."""
        sock = self.connection
        sock.setblocking(False)
        if d := self.rfile.read1(65536):    # déjà lu avec les en-têtes
            yield d
        while alive():
            if select.select([sock], [], [], .5)[0]:
                if not (d := sock.recv(65536)):
                    return
                yield d

    def _chunks(self, alive):
        """Corps de la requête par morceaux ; b"" quand la fin est annoncée, rien si l'expéditeur disparaît."""
        raw, buf = self._raw(alive), b""
        chunked = self.headers.get("Transfer-Encoding", "").lower() == "chunked"
        left = 0 if chunked else int(self.headers.get("Content-Length", ""))
        first = True
        while True:
            while left > 0:
                if not buf and not (buf := next(raw, b"")):
                    return
                d, buf = buf[:left], buf[left:]
                left -= len(d)
                yield d
            if not chunked:
                yield b""
                return
            # fin du morceau précédent, puis taille du suivant
            while (end := buf.find(b"\n", 0 if first else buf.find(b"\n") + 1 or len(buf))) < 0:
                if len(buf) > 200 or not (d := next(raw, b"")):
                    return
                buf += d
            head, buf = buf[:end], buf[end + 1:]
            if not first:
                gap, _, head = head.partition(b"\n")
                if gap.strip():
                    return
            size, first = head.partition(b";")[0].strip(), False
            if not re.fullmatch(rb"[0-9a-fA-F]{1,12}", size):
                return
            left = int(size, 16)
            if not left:
                yield b""
                return

    def _csv(self, r, names):
        f = io.StringIO()
        w = csv.writer(f)
        w.writerow([n for _, n in CSV] + ["from_name", "to_name"])
        # un tableur exécuterait une cellule commençant par = + - @ : on la neutralise
        safe = lambda x: "'" + x if isinstance(x, str) and x[:1] in ("=", "+", "-", "@", "\t", "\r") else x
        for e in r["rows"]:
            e = {**e, "t": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(e["t"] / 1000))}
            w.writerow([safe(e.get(k, "")) for k, _ in CSV] + [safe(names.get(e.get("src"), "")), safe(names.get(e.get("dst"), ""))])
        self._send(200, ("\ufeff" + f.getvalue()).encode(), "text/csv", [("Content-Disposition", f'attachment; filename="netstat-{time.strftime("%Y%m%d-%H%M")}.csv"')])

    def _stream(self, every):
        app = self.app
        with app.lock:
            full = app.streams >= MAX_STREAMS
            if not full:
                app.streams += 1
        if full:
            return self._send(503, {"error": "streams"})
        try:
            if time.monotonic() - app.slow_t > 30:
                app.wake.set()
            last = self.headers.get("Last-Event-ID", "")
            v, seen, bins, quiet = int(last) if last.isdigit() and len(last) < 18 else None, {}, {}, 0
            self.close_connection = True
            self.send_response(200)
            self._heads("text/event-stream")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            while not app.stop.is_set() and self._ok():
                try:
                    v, m = app.message(v, seen, bins)
                except sqlite3.Error:
                    m = ""
                quiet = 0 if m else quiet + every
                if m:
                    self.wfile.write(f"id: {v}\ndata: {m}\n\n".encode())
                elif quiet >= 15:       # signe de vie : révèle aussi une page fermée sans prévenir
                    self.wfile.write(b": \n\n")
                    quiet = 0
                app.stop.wait(every)
        except OSError:                 # page fermée
            pass
        finally:
            with app.lock:
                app.streams -= 1

    # --- écriture ---
    def do_POST(self):
        try:
            self._post()
        except Bad as x:
            self._send(400, {"error": x.args[0], "field": x.args[1]})
        except No as x:
            self._refused(x)
        except Refus as x:
            self._send(403 if x.motif == "locked" else 409, {"error": x.motif} | ({"field": x.champ} if x.champ else {}) | ({"by": x.by} if x.by else {}))
        except (BrokenPipeError, ConnectionError, TimeoutError):
            self.close_connection = True
        except OSError:
            self._send(500, {"error": "disk"})

    def _events(self):
        """Entrée pour un autre outil : le jeton suffit, il ne donne aucun droit de lecture."""
        size = self.headers.get("Content-Length", "")
        tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if not self.app.conf.may_send(tok):
            self._send(401, {"error": "token"})
            return self._drain()
        if not size.isdigit() or int(size) > EVENTS:
            self._send(413 if size.isdigit() else 411, {"error": "size"})
            return self._drain()
        ok, bad = incoming(self.rfile.read(int(size)), time.time())
        lost = self.app.syslog.take(ok, bad)
        r = {"accepted": len(ok) - lost, "refused": bad, "lost": lost}
        if not ok:
            return self._send(400, {"error": "invalid", **r})
        self._send(429, {"error": "busy", **r}) if lost else self._send(200, r)

    def _act(self, what, b, ip):
        app, tok = self.app, self._read("netstat_act")
        opened = lambda t: self._cookie(t, OPEN, "netstat_act")
        text = lambda k: b[k] if isinstance(b.get(k), str) and len(b[k]) <= 200 else self._bad(k)
        if what == "unlock":
            s, t = app.unlock.unlock(ip, text("code"))
            app.diary.add("access", *{200: ("info", "unlock"), 403: ("warn", "code")}.get(s, ("bad", "locked")), {"ip": ip})
            return self._send(s, {"ok": True, "left": OPEN} if s == 200 else {"error": "code", "field": "code"} if s == 403 else {"error": "attempts"}, head=opened(t) if s == 200 else ())
        if what == "code":
            with app.setup_lock:            # le premier code se choisit librement, les suivants demandent l'ancien
                if app.conf["actions"]["code"] and not app.unlock.left(tok):
                    raise Refus("locked")
                app.unlock.set(text("code"))
            return self._send(200, {"ok": True, "left": OPEN}, head=opened(app.unlock.token()))
        if what == "lock":
            app.unlock.close(tok)
            return self._send(200, {"ok": True}, head=self._cookie("", 0, "netstat_act"))
        if what == "forget":                # code oublié : la clé d'écriture part avec lui
            if app.actions.pending():
                raise Refus("pending")
            app.conf.drop_actions()
            app.unlock.close(tok)
            return self._send(200, {"ok": True})
        if what not in ("plan", "do", "undo"):
            return self._send(404, {"error": "unknown"})
        if not app.unlock.left(tok):
            raise Refus("locked")
        try:
            if what == "plan":
                r = app.actions.plan(text("kind"), b["args"] if isinstance(b.get("args"), dict) else self._bad("args"), ip)
            elif what == "undo":
                r = app.actions.undo(text("id"), ip)
            else:
                try:
                    r = app.actions.do(text("token"), text("word") if "word" in b else "", ip)
                finally:
                    app.tables = None
                    if g := app.source("unifi"):
                        g.stale()
        except (Bad, Refus):
            raise
        except Exception as x:              # passerelle injoignable, clé refusée, réponse inattendue
            return self._send(502, {"error": motif(x)})
        self._send(200, r)

    def _hosting(self, what, b, ip):
        """Portainer et NPM : ordres et journaux, derrière le code des actions."""
        app = self.app
        if what not in ("do", "logs", "check"):
            return self._send(404, {"error": "unknown"})
        if not app.unlock.left(self._read("netstat_act")):
            raise Refus("locked")
        src = b.get("src") if what == "do" else "portainer"
        if src not in ("portainer", "npm"):
            self._bad("src")
        x, i, verb = app.source(src), b.get("id"), b.get("verb")
        if not x:
            raise Refus("off")
        if what != "check" and type(i) is not (str if src == "portainer" else int):
            self._bad("id")
        if what == "do" and verb not in (("start", "stop", "restart") if src == "portainer" else ("start", "stop")):
            self._bad("verb")
        try:
            if what == "check":
                x.again()
                x.poll()
                return self._send(200, {"left": x.net["left"]})
            if what == "logs":
                return self._send(200, x.logs(b.get("env"), i))
            try:
                name = x.act(b.get("env") if src == "portainer" else str(b.get("kind")), i, verb)
            except (Refus, KeyError):
                raise
            except Exception as e:
                app.deeds.add(ip, src, verb, str(b.get("name") or i)[:100], motif(e))
                raise
            app.deeds.add(ip, src, verb, name)
        except KeyError:
            raise Refus("gone") from None
        except Refus:
            raise
        except Exception as e:
            return self._send(502, {"error": motif(e)})
        self._send(200, {"name": name})

    @staticmethod
    def _bad(field):
        raise Bad("invalid", field)

    def _post(self):
        app, path = self.app, urlsplit(self.path).path
        if path == "/api/capture/open":
            return self._open()
        if path == "/api/speed":
            return self._up()
        if path == "/api/events":
            return self._events()
        size = self.headers.get("Content-Length", "")
        if not size.isdigit() or int(size) > BODY:
            self.close_connection = True
            return self._send(413 if size.isdigit() else 411, {"error": "size"})
        raw = self.rfile.read(int(size))
        origin = self.headers.get("Origin")
        # en-tête propre à notre page : un autre site ne peut pas l'envoyer
        if not self._host() or self.headers.get("X-NetStat") != "1" or origin and urlsplit(origin).netloc != self.headers.get("Host"):
            return self._send(403, {"error": "host"})
        try:
            b = json.loads(raw)
            if not isinstance(b, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self._send(400, {"error": "invalid"})
        ip = self.client_address[0]
        if path == "/api/login":
            if not isinstance(b.get("password"), str):
                return self._send(400, {"error": "invalid"})
            s = app.auth.attempt(ip, b["password"])
            app.diary.add("access", *{200: ("info", "login"), 403: ("warn", "refused")}.get(s, ("bad", "locked")), {"ip": ip})
            return self._send(s, {"ok": s == 200} if s == 200 else {"error": "password" if s == 403 else "attempts"}, head=self._cookie(app.auth.token()) if s == 200 else ())
        if path == "/api/setup":
            with app.setup_lock:
                if app.auth.mode == "password" or app.auth.mode and app.conf["setup"]:
                    return self._send(409, {"error": "done"})
                return self._access(b)
        if not self._ok():
            return self._send(401, {"error": "login"})
        if path.startswith("/api/act/"):
            return self._act(path[9:], b, ip)
        if path.startswith("/api/host/"):
            return self._hosting(path[10:], b, ip)
        if path.startswith("/api/capture/"):
            self._may()
            what = path[13:]
            if what == "arm":
                if type(b.get("seconds")) is not int:
                    raise Bad("invalid", "seconds")
                return self._send(200, {"token": app.capture.arm(b["seconds"], b.get("name", ""))})
            if what not in ("stop", "clear"):
                return self._send(404, {"error": "not_found"})
            getattr(app.capture, what)()
            return self._send(200, app.capture.state())
        if path == "/api/events/key":
            if type(b.get("on")) is not bool:
                raise Bad("invalid", "on")
            tok = app.conf.set_events(b["on"])
            return self._send(200, {"token": tok} if tok else {"ok": True})
        if path == "/api/settings":
            app.protect(b, self._read("netstat_act"))
            was = {k: dumps(app.conf[k]) for k in b if k in DEFAULT}
            app.update(b)
            what = sorted(k for k in was if k not in TASTE and dumps(app.conf[k]) != was[k])
            if what:
                app.diary.add("settings", "info", "changed", {"what": what, "ip": ip})
            return self._send(200, {"ok": True, "conf": app.conf.public()})
        if path == "/api/threat":
            l = b.get("i") if isinstance(b.get("i"), list) else [b.get("i")]
            if not 0 < len(l) <= 300 or any(type(i) is not int for i in l) or type(b.get("done")) is not bool:
                raise Bad("invalid", "i")
            if not app.threats.done(l, b["done"]):
                raise Bad("not_found", "i")
            app.threat_n = app.store.threat_count()
            return self._send(200, {"ok": True})
        if path == "/api/seen":
            l = b.get("items")
            if not isinstance(l, list) or not 0 < len(l) <= 20 or not all(isinstance(a, dict) and isinstance(a.get("kind"), str) and isinstance(a.get("dev"), str) and type(a.get("t")) is int for a in l):
                raise Bad("invalid", "items")
            app.alerts.ack(l)
            return self._send(200, {"wall": app.alerts.wall()})
        if path == "/api/alert":
            ids, kind, dev, on, hours = b.get("ids"), b.get("kind"), b.get("dev"), b.get("seen"), b.get("hours")
            if ids is not None:
                if not isinstance(ids, list) or not 0 < len(ids) <= 500 or not all(type(i) is int for i in ids) or type(on) is not bool:
                    raise Bad("invalid", "ids")
                app.alerts.seen(set(ids), on)
            else:
                if kind not in RULES or not isinstance(dev, str) or len(dev) > 200 or type(hours) is not int or not 0 <= hours <= 720:
                    raise Bad("invalid", "hours")
                app.alerts.snooze(kind, dev, hours)
            return self._send(200, {"rows": app.alerts.incidents(), "active": app.alerts.active()})
        if path == "/api/chats":
            return self._send(200, app.notifier.chats())
        if path == "/api/test":
            return self._send(200, app.test(b))
        if path == "/api/trust":
            kind, _, k = str(b.get("src")).partition(":")
            if (k not in app.conf[kind]) if kind in MULTI and k else b.get("src") not in (*SECRET, "mqtt"):
                raise Bad("invalid", "src")
            app.trust(b["src"])
            return self._send(200, {"ok": True})
        if path == "/api/tool":
            if b.get("stop"):
                app.tools.stop()
                return self._send(200, {"ok": True})
            try:
                if b.get("kind") in HOME and app.honeypots()[1] and b.get("force") is not True:
                    raise Stop("honeypot_unknown")
                ok = app.tools.start(b.get("kind"), b)
            except ValueError as x:
                raise Bad("invalid", str(x)) from None
            except Stop as x:
                return self._send(409, {"error": x.args[0]})
            return self._send(200 if ok else 409, {"ok": ok} if ok else {"error": "busy"})
        if path == "/api/check":
            if b.get("stop"):
                app.auditor.checks.stop()
                return self._send(200, {"ok": True})
            try:
                ok = app.auditor.start(b.get("id"), b.get("force") is True)
            except ValueError:
                raise Bad("invalid", "id") from None
            except Skip as x:
                return self._send(409, {"error": x.args[0]})
            return self._send(200 if ok else 409, {"ok": ok} if ok else {"error": "busy"})
        if path == "/api/finding":
            k, why = b.get("key"), b["why"].strip() if isinstance(b.get("why"), str) else ""
            if b.get("undo") is True:
                return self._send(200, {"ok": isinstance(k, str) and app.store.finding_undo(k)})
            x = next((x for x in app.audit()["find"] if x["key"] == k and x["k"] not in STATE), None)
            if not x:
                raise Bad("invalid", "key")
            if not 0 < len(why) <= 200:
                raise Bad("invalid", "why")
            app.store.finding_ok(k, x["sev"], why)
            return self._send(200, {"ok": True})
        if path in ("/api/scan", "/api/detect"):
            what = app.scan if path == "/api/scan" else app.detect
            if b.get("stop"):
                what.stop()
                return self._send(200, {"ok": True})
            net = b["net"] if isinstance(b.get("net"), str) else ""
            try:
                subnet(net)
                skip, err = app.honeypots()
                if err and b.get("force") is not True:
                    return self._send(409, {"error": "honeypot"})
                if what is app.detect and b.get("gateway") is True:
                    return self._send(200, {"found": what.gateway(net, skip)})
                ok = what.start(net, skip)
            except ValueError:
                raise Bad("invalid", "net") from None
            return self._send(200 if ok else 409, {"ok": ok} if ok else {"error": "busy"})
        if path == "/api/geo":
            return self._send(200, app.get_geo())
        if path == "/api/logout":
            return self._send(200, {"ok": True}, head=self._cookie("", 0))
        if path == "/api/access":
            if app.auth.mode == "password":
                s = app.auth.attempt(ip, b["current"] if isinstance(b.get("current"), str) else "")
                if s != 200:
                    return self._send(s, {"error": "password" if s == 403 else "attempts", "field": "current"})
            return self._access(b)
        self._send(404, {"error": "not_found"})

    def _access(self, b):
        if b.get("mode") == "open":
            self.app.conf.set_open()
            return self._send(200, {"ok": True})
        if b.get("mode") != "password":
            raise Bad("invalid", "mode")
        self.app.conf.set_password(b.get("password"))
        self._send(200, {"ok": True}, head=self._cookie(self.app.auth.token()))


class Server(ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 32

    def handle_error(self, request, client_address):
        pass


def make(app, host="0.0.0.0", port=None):
    return Server((host, app.port if port is None else port), type("H", (Handler,), {"app": app}))


def main():
    app = App(os.environ, os.environ.get("DATA_DIR", "/data"))
    srv = make(app)
    app.start()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: threading.Thread(target=srv.shutdown).start())
    print(f"NetStat Ubi {VERSION} : page {app.port}, journal UDP {app.sysport}, accès {app.auth.mode or 'à choisir au premier démarrage'}, "
          f"sources {', '.join(app.run) or 'à régler dans la page'}", flush=True)
    srv.serve_forever()
    app.close()


if __name__ == "__main__":
    main()
