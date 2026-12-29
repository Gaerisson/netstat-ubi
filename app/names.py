"""Noms donnés aux appareils par le DNS local (recherche inverse), quand la passerelle n'en connaît pas."""
import ipaddress, os, re, socket, struct, time
from .packets.decode import dns

HOUR, REST, MANY, TRIES = 3600, 600, 40, 2      # un serveur muet deux fois de suite est laissé tranquille dix minutes


def ask(ip, server, timeout=1.0):
    """Nom complet de cette adresse, « » si le serveur n'en connaît pas ; OSError s'il ne répond pas."""
    ref = os.urandom(2)
    name = ipaddress.ip_address(ip).reverse_pointer
    q = ref + b"\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\x0c\0\1"
    fam, kind, proto, _, to = socket.getaddrinfo(*server[:2], type=socket.SOCK_DGRAM)[0]
    with socket.socket(fam, kind, proto) as s:
        s.connect(to)
        s.send(q)
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
            d = s.recv(4096)
            r = dns(d) if d[:2] == ref else None
            if r and r["qr"]:
                return next((a[3] for a in r["an"] if a[1] == 12), "").rstrip(".")


def short(name, ip):
    """« nas.home.arpa » devient « nas ». Un nom fabriqué à partir de l'adresse n'apprend rien."""
    n = name.split(".")[0]
    if not re.fullmatch(r"[\w-]{1,60}", n) or n.isdigit() or re.sub(r"\D+", "-", ip).strip("-") in re.sub(r"\D+", "-", name):
        return ""
    return n


class Names:
    def __init__(self, ask=ask, clock=time.monotonic):
        self.ask, self.clock, self.got, self.rest = ask, clock, {}, {}

    def all(self):
        return {i: n for i, (_, n) in self.got.copy().items() if n}

    def refresh(self, ips, servers):
        now, done, miss = self.clock(), 0, {}
        for ip in dict.fromkeys(ips):
            old = self.got.get(ip)
            try:
                if old and now - old[0] < HOUR or not ipaddress.ip_address(ip).is_private:
                    continue
            except ValueError:
                continue
            if done >= MANY:
                break
            name, heard = "", False
            for s in servers:
                if now - self.rest.get(s, -REST) < REST:
                    continue
                try:
                    name, heard = short(self.ask(ip, s), ip), True
                    miss[s] = 0
                except OSError:
                    miss[s] = miss.get(s, 0) + 1
                    if miss[s] >= TRIES:
                        self.rest[s] = now
                if name:
                    break
            if heard:
                self.got[ip], done = (now, name), done + 1
            elif all(now - self.rest.get(s, -REST) < REST for s in servers):
                break
        if len(self.got) > 5000:
            self.got.clear()
