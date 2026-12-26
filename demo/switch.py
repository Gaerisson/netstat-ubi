"""Faux commutateur d'une autre marque, lu en SNMP v3 par la démonstration."""
import threading
import time

from app.modules import snmp as S
from tests.test_snmp import IF, L, X, Fake

from . import fake

MAC, USER, PASSWORD = fake.MAC(0, 6), "lecture", "demonstration"
PORTS = {1: (1, None), 3: (3, "Télé salon"), 4: (4, "NAS"), 5: (5, "Onduleur")}      # port -> appareil branché ; 1 = liaison montante
SPEED = {1: 10000, 4: 10000}


def raw(mac):
    return bytes.fromhex(mac.replace(":", ""))


def tables():
    d = {S.SYSTEM[0]: "Switch 10 GbE de démonstration".encode(), S.SYSTEM[1]: (1, 3, 6, 1, 4, 1, 4526, 100), S.SYSTEM[2]: 86400_00, S.SYSTEM[3]: b"Switch atelier", S.SYSTEM[4]: raw(MAC),
         L + "4.0.1.1": 4, L + "5.0.1.1": raw(fake.SW1), L + "7.0.1.1": b"Port 5", L + "9.0.1.1": b"Switch baie", S.LOCAL + ".1": b"xg1"}
    macs = {name: fake.MAC(1, i) for i, (name, *_) in enumerate(fake.DEVICES)}
    seen = {fake.GW: 1, fake.SW1: 1, fake.SW2: 1, macs["Poste atelier"]: 1, macs["Console"]: 1, **{macs[n]: p for p, (_, n) in PORTS.items() if n}}
    d.update({S.QFDB + ".1." + ".".join(map(str, raw(m))): p for m, p in seen.items()})
    for n in range(1, 11):
        i, on = 100 + n, n in PORTS
        d.update({f"{S.BASE}.{n}": i, f"{IF}3.{i}": 6, f"{IF}8.{i}": 1 if on else 2, f"{IF}14.{i}": 0, f"{IF}20.{i}": 0, f"{X}1.{i}": b"xg%d" % n,
                  f"{X}15.{i}": SPEED.get(n, 1000) if on else 0, f"{X}6.{i}": 0, f"{X}10.{i}": 0})
    return d


def start(stop):
    """Lance le faux commutateur et fait avancer ses compteurs ; rend ses réglages."""
    a = Fake(tables(), user=USER.encode(), password=PASSWORD)

    def run():
        while not stop.wait(1):
            t = time.time()
            for n in PORTS:
                for col, k in (("6", 1.6), ("10", 9)):
                    a.d[S.dotted(f"{X}{col}.{100 + n}")] += int(k * 1e6 * (4 if n == 1 else 1) * fake.wave(n, t, 6))
    threading.Thread(target=run, daemon=True).start()
    return {"atelier": {"enabled": True, "name": "Switch atelier", "host": "127.0.0.1", "port": a.port, "version": "3", "user": USER, "auth": "sha", "password": PASSWORD}}
