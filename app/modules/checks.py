"""Contrôles de sécurité sur les appareils du réseau : ce qui est ouvert, et comment c'est protégé.

Une sonde constate et ne tente jamais d'entrer : aucun mot de passe, aucune communauté SNMP, aucun accès anonyme.
Une page web est lue une fois, comme le ferait un navigateur ; les autres ports ne reçoivent rien du tout.
"""
import re, socket, ssl, threading, warnings
from concurrent.futures import ThreadPoolExecutor

from .detect import opened
from .monitor import now, validity
from .tools import _web

WEB, TLS = (80, 81, 8000, 8080, 8081, 8888), (443, 8443)
TELNET, REMOTE = (23, 2323), (3389, 5900, 5901)
DATA = {1433: "SQL Server", 2375: "Docker", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
PORTS = tuple(sorted({21, 22, 139, 445, 554, 1883, *WEB, *TLS, *TELNET, *REMOTE, *DATA}))
# Liste élargie, au choix : services courants à la maison. Les ports d'impression (515, 631, 9100…) n'y sont jamais.
WIDE = tuple(sorted({*PORTS, 53, 111, 135, 389, 548, 636, 853, 873, 990, 1400, 1880, 1984, 2049, 2222, 3000, 3001, 3260, 3493, 5000, 5001, 5201, 5357, 5672, 5985, 6443, 6789,
                     7000, 7878, 8006, 8007, 8009, 8086, 8096, 8112, 8123, 8181, 8291, 8554, 8728, 8883, 8920, 8989, 9000, 9090, 9091, 9443, 10000, 15672, 32400, 51413}))
RATE, HANDS, LOT = 40, 8, 8
SIGN = re.compile(rb"""<input[^>]*\btype\s*=\s*["']?password\b""", re.I)
OLD = (("1.0", ssl.TLSVersion.TLSv1), ("1.1", ssl.TLSVersion.TLSv1_1))
warnings.filterwarnings("ignore", message=r"ssl\.TLSVersion\.TLSv1", category=DeprecationWarning)      # parlé exprès
SEARCH = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"


def _awake(ip, ports, wait):
    """Un refus net est une réponse : l'appareil est là, simplement fermé."""
    for p in ports:
        try:
            socket.create_connection((ip, p), wait).close()
            return True
        except ConnectionRefusedError:
            return True
        except OSError:
            pass
    return False


def _login(ip, port, wait):
    """Vrai si la page demande de s'identifier ; une redirection n'en est pas une."""
    head, _, body = _web(ip, port, False, wait).partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/\S+ (\d{3})", head)
    return bool(m) and (m[1] == b"401" or m[1][:1] == b"2" and bool(SIGN.search(body)))


def _hello(ip, port, wait, low=ssl.TLSVersion.TLSv1, high=ssl.TLSVersion.MAXIMUM_SUPPORTED):
    """Ouvre une session chiffrée, rend le certificat présenté et n'envoie rien d'autre."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    c.set_ciphers("ALL:@SECLEVEL=0")            # il faut parler l'ancien protocole pour savoir s'il est accepté
    c.minimum_version, c.maximum_version = low, high
    with socket.create_connection((ip, port), wait) as s, c.wrap_socket(s) as w:
        return w.getpeercert(True) or b""


def _older(ip, port, wait, pace):
    """Anciennes versions de TLS encore acceptées. Sans réponse, ou si ce poste ne sait pas les parler, l'erreur remonte."""
    out = []
    for name, v in OLD:
        pace()
        try:
            _hello(ip, port, wait, v, v)
            out.append(name)
        except TimeoutError:
            raise
        except ssl.SSLError as e:
            if e.reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
                raise
        except OSError:
            pass                                # coupé net : refusé
    return out


def probe(ip, ports=PORTS, web=WEB, tls=TLS, wait=1, pace=None):
    """État d'un appareil ; « up » est faux s'il n'a rien répondu du tout, éteint ou muet. « fail » nomme ce qui n'a pas pu être vérifié, sans arrêter le reste."""
    pace, fail = pace or (lambda: None), set()
    r = {"open": [], "login": [], "secure": False, "old": {}, "expired": {}}

    def safe(what, do):
        try:
            return do()
        except Exception:                       # un appareil peut répondre n'importe quoi
            fail.add(what)

    ports = sorted(ports)
    for i in range(0, len(ports), LOT):
        lot = ports[i:i + LOT]
        for _ in lot:
            pace()
        r["open"] += safe("ports", lambda: opened(ip, lot, wait)) or []
    r["open"].sort()
    r["up"] = bool(r["open"]) or bool(safe("ports", lambda: _awake(ip, ports[:3], wait)))
    for p in r["open"]:
        if p in web:
            pace()
            if safe("web", lambda: _login(ip, p, wait)):
                r["login"].append(p)
        elif p in tls:
            pace()
            der = safe("cert", lambda: _hello(ip, p, wait))
            if der is None:
                continue
            r["secure"] = True
            v = validity(der)
            if v and v[1] < now():
                r["expired"][p] = int((now() - v[1]) // 86400)
            if old := safe("tls", lambda: _older(ip, p, wait, pace)):
                r["old"][p] = old
    return {**r, "fail": sorted(fail), "wide": set(ports) > set(PORTS)}


def upnp(ip, wait=1.5, port=1900):
    """La passerelle répond-elle à une recherche UPnP ? None si la question n'a pas pu être posée."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(wait)
            s.connect((ip, port))
            s.send(SEARCH.encode())
            try:
                return b"InternetGatewayDevice" in s.recv(2048)
            except (TimeoutError, ConnectionError):
                return False
    except OSError:
        return None


class Checks:
    """Un passage à la fois ; le débit est commun à tous les appareils."""
    def __init__(self, probe=probe, rate=RATE):
        self.probe, self.gap, self.lock, self.turn = probe, 1 / rate, threading.Lock(), threading.Lock()
        self.total, self.done, self.on, self.halt = 0, 0, False, threading.Event()

    def start(self, targets, each, end=None, **opts):
        """`targets` : (id, ip) ; `opts` va à la sonde. `each(id, ip, relevé ou None)` après chaque appareil, `end(complet)` à la fin."""
        targets = list(targets)
        with self.lock:
            if self.on:
                return False
            self.total, self.done, self.on, self.halt = len(targets), 0, True, threading.Event()
        threading.Thread(target=self._run, args=(targets, each, end, self.halt, opts), daemon=True, name="checks").start()
        return True

    def stop(self):
        self.halt.set()

    def _pace(self):
        with self.turn:
            self.halt.wait(self.gap)

    def _one(self, i, ip, each, halt, opts):
        if halt.is_set():
            return
        try:
            r = self.probe(ip, pace=self._pace, **opts)
        except Exception:
            r = None
        if halt.is_set():                       # relevé peut-être incomplet
            return
        try:
            each(i, ip, r)
        finally:
            with self.lock:
                self.done += 1

    def _run(self, targets, each, end, halt, opts):
        try:
            with ThreadPoolExecutor(HANDS, "checks") as pool:
                for i, ip in targets:
                    pool.submit(self._one, i, ip, each, halt, opts)
            if end:
                end(not halt.is_set())
        finally:
            self.on = False

    def state(self):
        with self.lock:
            return {"on": self.on, "done": self.done, "total": self.total}
