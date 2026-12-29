"""Recherche d'appareils sur un sous-réseau privé, lancée à la main et à débit limité. Aucun identifiant n'est essayé."""
import ipaddress
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from app.modules.snmp import BRANDS, discovery, open3

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
PORTS = (80, 443, 22)
RATE, MOST = 40, 1024


def subnet(s):
    n = ipaddress.ip_network(str(s).strip(), strict=False)
    if n.version != 4 or n.num_addresses > MOST or not any(n.subnet_of(p) for p in PRIVATE):
        raise ValueError("sous-réseau")
    return n


def engine(e):
    """Marque et adresse matérielle lues dans un numéro de moteur SNMP (RFC 3411)."""
    if len(e) < 5:
        return "", ""
    brand = BRANDS.get(int.from_bytes(e[:4], "big") & 0x7FFFFFFF, "")
    return brand, ":".join(f"{x:02x}" for x in e[5:11]) if e[0] & 128 and e[4] == 3 and len(e) >= 11 else ""


def probe(ip, port=161, ports=PORTS, wait=.7):
    """Fiche d'une adresse qui répond, sinon None."""
    out, alive = {"ip": ip, "mac": "", "brand": "", "snmp": False, "ports": []}, False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.settimeout(wait)
        try:
            u.connect((ip, port))
            u.send(discovery())
        except OSError:
            pass
        for p in ports:
            with socket.socket() as t:
                t.settimeout(wait)
                try:
                    t.connect((ip, p))
                    out["ports"].append(p)
                    alive = True
                except ConnectionRefusedError:
                    alive = True
                except OSError:
                    pass
        try:
            out["brand"], out["mac"] = engine(open3(u.recv(4096))["engine"])
            out["snmp"] = alive = True
        except ConnectionRefusedError:
            alive = True
        except (OSError, ValueError, IndexError, TypeError):
            pass
    return out if alive else None


class Scan:
    def __init__(self, probe=probe, rate=RATE):
        self.probe, self.rate, self.lock = probe, rate, threading.Lock()
        self.net, self.total, self.done, self.on, self.found, self.halt, self.skipped = "", 0, 0, False, [], threading.Event(), []

    def start(self, net, skip=()):
        """Lance la recherche ; les adresses de `skip` ne reçoivent aucun essai."""
        n, skip = subnet(net), set(skip)
        with self.lock:
            if self.on:
                return False
            every = [str(x) for x in n.hosts()]
            hosts, self.skipped = [x for x in every if x not in skip], [x for x in every if x in skip]
            self.net, self.total, self.done, self.on, self.found, self.halt = str(n), len(hosts), 0, True, [], threading.Event()
        threading.Thread(target=self._run, args=(hosts, self.halt), daemon=True, name="scan").start()
        return True

    def stop(self):
        self.halt.set()

    def _one(self, ip, halt):
        r = None if halt.is_set() else self.probe(ip)
        with self.lock:
            self.done += 1
            if r:
                self.found.append(r)

    def _run(self, hosts, halt):
        try:
            with ThreadPoolExecutor(32, "scan") as pool:
                for ip in hosts:
                    if halt.wait(1 / self.rate):
                        break
                    pool.submit(self._one, ip, halt)
        finally:
            self.on = False

    def state(self, known=None):
        known = known or {}
        with self.lock:
            l = sorted(self.found, key=lambda x: ipaddress.ip_address(x["ip"]))
            return {"net": self.net, "on": self.on, "done": self.done, "total": self.total, "skipped": list(self.skipped), "found": [{**x, "mac": x.get("mac") or known.get(x["ip"], ("", ""))[1], "known": known.get(x["ip"], ("", ""))[0]} for x in l]}
