"""Images des appareils et logos des opérateurs, prises chez Ubiquiti par le serveur et gardées sur le disque.
Le navigateur ne contacte donc jamais ce site : seul un numéro de modèle ou d'opérateur sort d'ici."""
import os, re, threading, time
from .net import Client, HttpError

CAP = 200_000
DAY, REST = 86400, 60       # image inconnue : redemandée le lendemain ; site injoignable : une minute de repos
WHERE = {"dev": "/fingerprint/0/{}_101x101.png", "asn": "/asn/{}_101x101.png"}
MAGIC = b"\x89PNG\r\n\x1a\n"


class Images:
    def __init__(self, folder, fetch=None, clock=time.monotonic):
        c = Client("https://static.ui.com", timeout=5, cap=CAP, pin="ca")
        self.folder, self.clock, self.fetch = folder, clock, fetch or (lambda path: c.send("GET", path))
        self.none, self.rest, self.lock = {}, None, threading.Lock()

    def get(self, kind, n):
        if kind not in WHERE or not re.fullmatch(r"[0-9]{1,10}", n):
            return None
        path = os.path.join(self.folder, f"{kind}-{n}.png")
        with self.lock:
            try:
                with open(path, "rb") as f:
                    return f.read()
            except OSError:
                pass
            now = self.clock()
            if self.rest is not None and now - self.rest < REST or now - self.none.get((kind, n), -DAY) < DAY:
                return None
            try:
                d = self.fetch(WHERE[kind].format(n))
            except HttpError:
                d = b""
            except Exception:
                self.rest = now
                return None
            if not d.startswith(MAGIC) or len(d) > CAP:
                if len(self.none) > 5000:
                    self.none.clear()
                self.none[kind, n] = now
                return None
            try:
                os.makedirs(self.folder, exist_ok=True)
                with open(path + ".tmp", "wb") as f:
                    f.write(d)
                os.replace(path + ".tmp", path)
            except OSError:
                pass
            return d
