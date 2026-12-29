"""Reconnaît la passerelle et les services utiles d'un réseau privé à ce qu'ils disent d'eux-mêmes. Lecture seule, sans identifiant."""
import selectors
import socket
import time

from app.modules import webswitch
from app.modules.scan import Scan, subnet
from app.net import Client, HttpError

WAIT, CAP = .7, 1 << 18
# port -> ce qui peut y répondre, dans l'ordre des essais
WHERE = {443: [("https", "unifi")], 80: [("http", "adguard"), ("http", "webswitch")], 3000: [("http", "adguard")], 81: [("http", "npm"), ("https", "npm")],
         8006: [("https", "proxmox")], 8123: [("http", "ha"), ("https", "ha")], 3001: [("http", "kuma"), ("https", "kuma")],
         9443: [("https", "portainer")], 9000: [("http", "portainer")]}
GATEWAY = {443: WHERE[443]}
FIRST = (1, 254)        # adresses habituelles d'une passerelle


def _unifi(c):
    d = c("/api/system")
    if isinstance(d["hardware"]["shortname"], str):
        return str(d.get("name") or d["hardware"]["shortname"])[:60]


def _adguard(c):
    if b"<title>Login</title>" not in c.send("GET", "/login.html"):
        return None
    try:
        c.send("GET", "/control/status")
    except HttpError as x:
        return "" if x.status == 401 else None


def _npm(c):
    d = c("/api/")
    return "" if d["status"] == "OK" and "version" in d else None


# chaque lecteur rend un nom (peut-être vide), None ou une erreur si ce n'est pas lui
READ = {
    "unifi": _unifi, "adguard": _adguard, "npm": _npm,
    "proxmox": lambda c: "" if b"Proxmox Virtual Environment" in c.send("GET", "/") else None,
    "ha": lambda c: "" if c("/manifest.json")["name"] == "Home Assistant" else None,
    "kuma": lambda c: "" if c("/api/entry-page")["type"] == "entryPage" else None,
    "webswitch": webswitch.model,
    "portainer": lambda c: "" if {"Version", "InstanceID"} <= set(c("/api/status")) else None,
}


def address(scheme, ip, port):
    return f"{scheme}://{ip}" + ("" if port == {"http": 80, "https": 443}[scheme] else f":{port}")


def opened(ip, ports, wait=WAIT):
    """Ports qui acceptent une connexion, tous essayés en même temps."""
    out, end = [], time.monotonic() + wait
    with selectors.DefaultSelector() as sel:
        try:
            for p in ports:
                s = socket.socket()
                s.setblocking(False)
                sel.register(s, selectors.EVENT_WRITE, p)
                s.connect_ex((ip, p))
            while sel.get_map() and (left := end - time.monotonic()) > 0:
                for k, _ in sel.select(left):
                    if not k.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                        out.append(k.data)
                    sel.unregister(k.fileobj)
                    k.fileobj.close()
        finally:
            for k in list(sel.get_map().values()):
                k.fileobj.close()
    return sorted(out)


def look(ip, where=WHERE):
    """Services reconnus à cette adresse, sinon None."""
    found = []
    for port in opened(ip, where):
        for scheme, src in where[port]:
            url = address(scheme, ip, port)
            c = Client(url, timeout=3, cap=CAP)
            try:
                name = READ[src](c)
            except Exception:       # réponse d'un autre service : ce n'est pas lui, quelle qu'en soit la forme
                continue
            finally:
                c.close()
            if name is not None:
                found.append({"src": src, "url": url, "name": name})
                break
    return {"ip": ip, "found": found} if found else None


class Detect(Scan):
    def __init__(self, probe=look, rate=20):
        super().__init__(probe, rate)

    def gateway(self, net, skip=()):
        """Passerelle UniFi aux adresses habituelles seulement : la réponse est immédiate."""
        n = subnet(net)
        ips = [str(n.network_address + i) for i in FIRST if i < n.num_addresses - 1]
        return [x for ip in ips if ip not in skip for x in (self.probe(ip, GATEWAY) or {"found": ()})["found"]]

    def state(self, known=None):
        d = super().state()
        return {k: d[k] for k in ("net", "on", "done", "total")} | {"skipped": len(d["skipped"]), "found": [x for h in d["found"] for x in h["found"]]}
