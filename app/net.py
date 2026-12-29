"""Client HTTP minimal : connexion gardée ouverte, pas de redirection, certificat vérifié avant tout envoi de secret."""
import hashlib
import http.client
import json
import ssl
import threading
from urllib.parse import urlsplit


class HttpError(Exception):
    """`said` : motif annoncé par la passerelle dans le corps de sa réponse, quand elle en donne un. `text` : sa phrase, telle quelle."""
    def __init__(self, status, said="", text=""):
        super().__init__(f"HTTP {status}")
        self.status, self.said, self.text = status, said, text


SAID = {"api.err.FixedIpAlreadyUsedByClient": "held", "api.err.NoPermission": "readonly", "api.err.LoginRequired": "auth"}


def said(data):
    """« meta.msg » d'une réponse d'erreur UniFi, sinon rien."""
    try:
        msg = json.loads(data)["meta"]["msg"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return ""
    return msg if isinstance(msg, str) and msg.startswith("api.err.") else ""


def words(data):
    """« message » d'une erreur de l'API officielle, sur une ligne et raccourci."""
    try:
        msg = json.loads(data)["message"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return ""
    return " ".join(msg.split())[:200] if isinstance(msg, str) else ""


class CertChanged(Exception):
    pass


class Motif(Exception):
    """Panne dont le motif est déjà connu de l'interface."""

    def __init__(self, motif):
        super().__init__(motif)
        self.motif = motif


def code(x):
    """Motif neutre d'une erreur, traduit par l'interface."""
    if isinstance(getattr(x, "motif", None), str):
        return x.motif
    if isinstance(x, HttpError):
        if x.said in SAID:
            return SAID[x.said]
        return "auth" if x.status in (401, 403) else f"http:{x.status}"
    if isinstance(x, (CertChanged, ssl.SSLCertVerificationError)):
        return "cert"
    if isinstance(x, (OSError, http.client.HTTPException)):
        return "unreachable"
    return "parse"


class Client:
    """pin : "" = première connexion (l'empreinte est alors retenue), "ca" = autorité reconnue, sinon empreinte SHA-256."""
    def __init__(self, base, headers=None, timeout=8, cap=16 << 20, pin="", on_pin=None):
        u = urlsplit(base)
        self.tls, self.host, self.port = u.scheme == "https", u.hostname, u.port
        self.path, self.headers, self.timeout, self.cap = u.path.rstrip("/"), headers or {}, timeout, cap
        self.pin, self.on_pin, self.con, self.lock = pin, on_pin, None, threading.Lock()
        self.cookies = {}               # ceux de la dernière réponse, valeurs telles que reçues

    def _open(self):
        if not self.tls:
            c = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            c.connect()
            return c
        if self.pin in ("", "ca"):
            c = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ssl.create_default_context())
            try:
                c.connect()
                self._keep("ca")
                return c
            except ssl.SSLCertVerificationError:
                c.close()
                if self.pin == "ca":
                    raise CertChanged from None
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
        c.connect()
        seen = hashlib.sha256(c.sock.getpeercert(True)).hexdigest()
        if self.pin and seen != self.pin:
            c.close()
            raise CertChanged
        self._keep(seen)
        return c

    def _keep(self, pin):
        if self.pin != pin:
            self.pin = pin
            if self.on_pin:
                self.on_pin(pin)

    def send(self, method, path, body=None, headers=None):
        with self.lock:
            for again in (True, False):
                old = self.con is not None
                try:
                    self.con = self.con or self._open()
                    self.con.request(method, self.path + path, body, {**self.headers, **(headers or {})})
                    r = self.con.getresponse()
                    data = r.read(self.cap + 1)
                    self.cookies = dict(c.split(";", 1)[0].strip().split("=", 1) for c in r.headers.get_all("Set-Cookie") or () if "=" in c.split(";", 1)[0])
                    if len(data) > self.cap:
                        raise ValueError("réponse trop grande")
                    if not 200 <= r.status < 300:
                        raise HttpError(r.status, said(data), words(data))
                    return data
                except HttpError:
                    raise
                except Exception as x:
                    self.close()
                    if not (again and old and method == "GET" and isinstance(x, (OSError, http.client.HTTPException))):
                        raise

    def __call__(self, path):
        return json.loads(self.send("GET", path))

    def close(self):
        if self.con:
            self.con.close()
            self.con = None
