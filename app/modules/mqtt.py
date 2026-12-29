"""Home Assistant par MQTT : un appareil « NetStat Ubi » annoncé tout seul, en lecture seule. Client MQTT 3.1.1 minimal, QoS 0."""
import hashlib, json, os, re, socket, ssl, threading, time
from collections import deque
from .. import VERSION
from ..net import CertChanged, Motif
from ..sources import Poller

HA = "homeassistant/status"
CONFIG = "homeassistant/device/netstat_ubi/config"
STATUS, STATE = "netstat_ubi/status", "netstat_ubi/state"
MALWARE = ("c2", "malware", "dga")
THREATS = ("scan", "sweep", "inner", "flood", "ips", "c2", "malware", "beacon", "spam", "dga", "exfil")
AWAY = 180    # un téléphone en veille quitte le Wi-Fi quelques instants
STALE = 600   # un événement plus vieux n'a plus de sens pour une automatisation
CAP = 1 << 20

# clé → (type, français, anglais, réglages)
ENTITIES = {
    "score": ("sensor", "Note de sécurité", "Security score", {"state_class": "measurement", "unit_of_measurement": "%", "icon": "mdi:shield-check"}),
    "problems": ("sensor", "Problèmes ouverts", "Open problems", {"state_class": "measurement", "icon": "mdi:shield-alert"}),
    "threats": ("sensor", "Menaces", "Threats", {"state_class": "measurement", "icon": "mdi:bug"}),
    "devices": ("sensor", "Appareils connectés", "Connected devices", {"state_class": "measurement", "icon": "mdi:devices"}),
    "down": ("sensor", "Débit reçu", "Download rate", {"state_class": "measurement", "device_class": "data_rate", "unit_of_measurement": "Mbit/s", "suggested_display_precision": 1}),
    "up": ("sensor", "Débit envoyé", "Upload rate", {"state_class": "measurement", "device_class": "data_rate", "unit_of_measurement": "Mbit/s", "suggested_display_precision": 1}),
    "latency": ("sensor", "Latence Internet", "Internet latency", {"state_class": "measurement", "device_class": "duration", "unit_of_measurement": "ms"}),
    "wan": ("sensor", "Liaison Internet active", "Active Internet link", {"icon": "mdi:wan"}),
    "dns": ("sensor", "Requêtes DNS sur 24 h", "DNS requests over 24 h", {"state_class": "measurement", "icon": "mdi:dns"}),
    "dns_blocked": ("sensor", "Part DNS bloquée", "DNS share blocked", {"state_class": "measurement", "unit_of_measurement": "%", "icon": "mdi:cancel"}),
    "last": ("sensor", "Dernière alerte", "Last alert", {"icon": "mdi:bell"}),
    "version": ("sensor", "Version", "Version", {"entity_category": "diagnostic", "icon": "mdi:tag"}),
    "internet": ("binary_sensor", "Internet", "Internet", {"device_class": "connectivity"}),
    "serious": ("binary_sensor", "Alerte grave en cours", "Serious alert in progress", {"device_class": "problem"}),
    "malware": ("binary_sensor", "Logiciel malveillant suspecté", "Suspected malware", {"device_class": "problem"}),
    "firewall": ("binary_sensor", "Journal du pare-feu reçu", "Firewall log received", {"entity_category": "diagnostic", "device_class": "connectivity"}),
    "new_device": ("event", "Nouvel appareil", "New device", {"event_types": ["new"], "icon": "mdi:devices"}),
    "threat": ("event", "Menace", "Threat", {"event_types": list(THREATS), "icon": "mdi:bug"}),
    "outage": ("event", "Coupure Internet", "Internet outage", {"event_types": ["down", "up"], "icon": "mdi:wan"}),
}


def slug(s):
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _word(s):
    b = s if isinstance(s, bytes) else s.encode()
    if len(b) > 65535:
        raise ValueError("texte trop long")
    return len(b).to_bytes(2, "big") + b


def _packet(kind, body=b""):
    size, n = bytearray(), len(body)
    while True:
        n, d = divmod(n, 128)
        size.append(d | (128 if n else 0))
        if not n:
            return bytes((kind,)) + bytes(size) + body


class Link:
    """Une liaison avec le courtier. pin : même règle que net.Client."""

    def __init__(self, c, client, will=None, pin="", on_pin=None, keep=60, timeout=8):
        self.c, self.client, self.will, self.pin, self.on_pin, self.keep, self.timeout = c, client, will, pin, on_pin, keep, timeout
        self.sock, self.buf, self.heard, self.pinged = None, bytearray(), 0, 0

    # --- ouverture ---
    def _tcp(self):
        return socket.create_connection((self.c["host"], self.c["port"]), self.timeout)

    def _wrap(self, ctx):
        raw = self._tcp()
        try:
            return ctx.wrap_socket(raw, server_hostname=self.c["host"])
        except BaseException:
            raw.close()
            raise

    def _tls(self):
        if self.pin in ("", "ca"):
            try:
                s, seen = self._wrap(ssl.create_default_context()), "ca"
            except ssl.SSLCertVerificationError:
                if self.pin == "ca":
                    raise CertChanged() from None
                s = None
            if s:
                return self._keep_pin(s, seen)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        s = self._wrap(ctx)
        seen = hashlib.sha256(s.getpeercert(True)).hexdigest()
        if self.pin and seen != self.pin:
            s.close()
            raise CertChanged()
        return self._keep_pin(s, seen)

    def _keep_pin(self, s, seen):
        if seen != self.pin:
            self.pin = seen
            if self.on_pin:
                self.on_pin(seen)
        return s

    def open(self):
        self.sock = self._tls() if self.c["tls"] else self._tcp()
        try:
            flags, tail = 2, _word(self.client)
            if self.will:
                flags |= 0x24
                tail += _word(self.will) + _word(b"offline")
            if self.c["user"]:
                flags |= 0x80
                tail += _word(self.c["user"])
                if self.c["password"]:
                    flags |= 0x40
                    tail += _word(self.c["password"])
            self._send(_packet(0x10, _word("MQTT") + bytes((4, flags)) + max(1, int(self.keep)).to_bytes(2, "big") + tail))
            end = time.monotonic() + self.timeout
            while not (p := self._next()):
                if self.buf and self.buf[0] != 0x20:
                    break
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError()
                self._fill(left)
            kind, body = p or (0, b"")
            if kind != 0x20 or len(body) != 2:
                raise ValueError("ce n'est pas un courtier MQTT")
            if body[1] in (4, 5):
                raise Motif("auth")
            if body[1]:
                raise ConnectionRefusedError()
        except BaseException:
            self.drop()
            raise
        self.heard = self.pinged = time.monotonic()

    # --- échanges ---
    def _send(self, data):
        self.sock.settimeout(self.timeout)
        self.sock.sendall(data)

    def _fill(self, wait):
        """Lit ce qui arrive ; faux si rien n'est venu à temps."""
        self.sock.settimeout(max(wait, .001))
        try:
            data = self.sock.recv(65536)
        except (TimeoutError, ssl.SSLWantReadError):
            return False
        if not data:
            raise ConnectionResetError()
        self.buf += data
        self.heard = time.monotonic()
        return True

    def _next(self):
        """Premier message entier du tampon, sinon None."""
        n = shift = 0
        for i in range(1, 5):
            if len(self.buf) <= i:
                return None
            n |= (self.buf[i] & 127) << shift
            shift += 7
            if self.buf[i] < 128:
                break
        else:
            raise ValueError("longueur illisible")
        if n > CAP:
            raise ValueError("message trop long")
        if len(self.buf) < i + 1 + n:
            return None
        kind, body = self.buf[0], bytes(self.buf[i + 1:i + 1 + n])
        del self.buf[:i + 1 + n]
        return kind, body

    def publish(self, topic, payload, retain=False):
        self._send(_packet(0x31 if retain else 0x30, _word(topic) + payload))

    def subscribe(self, topic):
        self._send(_packet(0x82, b"\x00\x01" + _word(topic) + b"\x00"))

    def read(self, wait):
        """Messages reçus en `wait` secondes au plus ; entretient aussi la liaison."""
        now = time.monotonic()
        if now - self.pinged >= self.keep / 2:
            self._send(b"\xc0\x00")
            self.pinged = now
        self._fill(wait)
        if time.monotonic() - self.heard > self.keep * 1.5:
            raise TimeoutError()
        out = []
        while (p := self._next()):
            kind, body = p
            if kind >> 4 != 3:
                continue
            k = int.from_bytes(body[:2], "big")
            skip = 2 if kind & 6 else 0
            out.append((body[2:2 + k].decode("utf-8", "replace"), body[2 + k + skip:]))
        return out

    def close(self):
        """Départ annoncé : le courtier n'envoie pas le message de fin."""
        try:
            if self.sock:
                self._send(b"\xe0\x00")
        except OSError:
            pass
        self.drop()

    def drop(self):
        s, self.sock = self.sock, None
        if s:
            s.close()


def _client():
    return "netstat-ubi-" + os.urandom(4).hex()


def probe(c, pin="", on_pin=None):
    """Essai de connexion : rien n'est publié."""
    link = Link(c, _client(), pin=pin, on_pin=on_pin)
    link.open()
    link.close()


def discovery(lang, tracked):
    """Annonce lue par Home Assistant. tracked : {repère: (nom, présent)}."""
    comps = {}
    for key, (platform, fr, en, more) in ENTITIES.items():
        c = {"platform": platform, "unique_id": f"netstat_ubi_{key}", "default_entity_id": f"{platform}.netstat_ubi_{key}", "name": fr if lang == "fr" else en, **more}
        if platform == "event":
            c["state_topic"] = f"netstat_ubi/event/{key}"
        else:
            c.update(state_topic=STATE, value_template="{{ value_json.%s }}" % key)
        comps[key] = c
    for s, (name, _) in sorted(tracked.items()):
        comps[f"device_{s}"] = {"platform": "device_tracker", "unique_id": f"netstat_ubi_device_{s}", "default_entity_id": f"device_tracker.netstat_ubi_{s}", "name": name,
                                "state_topic": f"netstat_ubi/device/{s}", "payload_home": "home", "payload_not_home": "not_home", "source_type": "router"}
    return {"device": {"identifiers": ["netstat_ubi"], "name": "NetStat Ubi", "manufacturer": "NetStat Ubi", "model": "Supervision réseau" if lang == "fr" else "Network monitoring", "sw_version": VERSION},
            "origin": {"name": "NetStat Ubi", "sw_version": VERSION}, "availability_topic": STATUS, "components": comps}


def _json(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":")).encode()


class Bridge(Poller):
    """Un seul fil tient la liaison ; les événements des autres fils passent par une file.

    facts() → état, tracked() → {repère: (nom, présent ou None)}, lang() → "fr" ou "en".
    turn : verrou commun, pour que l'ancien pont ait fini de partir avant que le nouveau arrive.
    """
    period = 30
    net = None

    def __init__(self, c, facts, tracked, lang, turn, pin="", on_pin=None, period=None):
        super().__init__(period)
        self.c, self.facts, self.tracked, self.lang, self.turn, self.pin, self.on_pin = c, facts, tracked, lang, turn, pin, on_pin
        self.retire, self.pause = False, 1
        self.waiting, self.wake = deque(maxlen=50), threading.Event()
        self.link, self.sent, self.away, self.near = None, {}, {}, set()
        self.config = None  # dernière annonce envoyée, gardée d'une liaison à l'autre

    # --- appelés par les autres fils ---
    def event(self, name, kind, /, **attrs):
        more = ENTITIES.get(name, (None, "", "", {}))[3]
        if kind in more.get("event_types", ()):
            self.waiting.append((time.time(), f"netstat_ubi/event/{name}", _json({"event_type": kind, **attrs})))

    def nudge(self):
        self.wake.set()

    # --- fil du pont ---
    def loop(self, stop):
        with self.turn:
            wait = 0
            while not stop.wait(wait):
                try:
                    self._session(stop)
                except Exception as x:  # un courtier en panne ne doit rien arrêter d'autre
                    wait = self.retry.failed(x)
                    self._drop()
            try:
                self._leave()
            except Exception:
                pass  # courtier injoignable au moment de partir : rien de plus à faire
            finally:
                self._drop()

    def _drop(self):
        if self.link:
            self.link.drop()
        self.link = None

    def _pinned(self, v):
        self.pin = v
        if self.on_pin:
            self.on_pin(v)

    def _open(self):
        link = Link(self.c, _client(), will=STATUS, pin=self.pin, on_pin=self._pinned)
        link.open()
        self.link, self.sent = link, {}

    def _put(self, topic, payload, always=False):
        if always or self.sent.get(topic) != payload:
            self.link.publish(topic, payload, retain=True)
            self.sent[topic] = payload

    def _session(self, stop):
        self._open()
        self.link.subscribe(HA)
        due = 0
        while not stop.is_set():
            if self.wake.is_set() or time.monotonic() >= due:
                self.wake.clear()
                self._tick()
                due = time.monotonic() + self.retry.ok()
            self._events()
            for topic, payload in self.link.read(self.pause):
                if topic == HA and payload == b"online":  # Home Assistant vient de redémarrer
                    self.sent, due = {}, 0

    def _tick(self):
        devs, state = self.tracked(), _json(self.facts())
        self._announce(devs)
        self._put(STATUS, b"online")
        self._put(STATE, state, always=True)
        now = time.time()
        for s, (_, home) in devs.items():
            topic = f"netstat_ubi/device/{s}"
            if home:
                self.away.pop(s, None)
                self.near.add(s)
                self._put(topic, b"home")
            elif home is False:
                since = self.away.setdefault(s, now)
                if s in self.near and now - since < AWAY:
                    self._put(topic, b"home")
                else:
                    self.near.discard(s)
                    self._put(topic, b"not_home")

    def _announce(self, devs):
        new = discovery(self.lang(), devs)
        gone = [k for k in (self.config or {}).get("components", ()) if k not in new["components"]]
        if gone:  # Home Assistant retire une entité quand il n'en reçoit plus que le type
            self.link.publish(CONFIG, _json({**new, "components": {**new["components"], **{k: {"platform": "device_tracker"} for k in gone}}}), retain=True)
            for k in gone:
                s = k.removeprefix("device_")
                self.link.publish(f"netstat_ubi/device/{s}", b"", retain=True)
                self.sent.pop(f"netstat_ubi/device/{s}", None)
                self.away.pop(s, None)
                self.near.discard(s)
        self._put(CONFIG, _json(new))
        self.config = new

    def _events(self):
        while self.waiting:
            item = t, topic, payload = self.waiting.popleft()
            if time.time() - t < STALE:
                try:
                    self.link.publish(topic, payload)
                except OSError:
                    self.waiting.appendleft(item)
                    raise

    def _leave(self):
        if not self.retire:
            if self.link:
                self.link.publish(STATUS, b"offline", retain=True)
                self.link.close()
            return
        if not self.link:
            self._open()
        known = {f"device_{s}" for s in self.tracked()} | {k for k in (self.config or {}).get("components", ()) if k.startswith("device_")}
        for topic in (CONFIG, STATE, STATUS, *(f"netstat_ubi/device/{k.removeprefix('device_')}" for k in sorted(known))):
            self.link.publish(topic, b"", retain=True)
        self.link.close()
