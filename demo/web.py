"""Faux petit switch sans SNMP, lu par sa page web dans la démonstration."""
import threading
import time

from tests.test_webswitch import INFO, LOGIN, Site, http, stats_page, status_page

from . import fake

MAC, PASSWORD = fake.MAC(0, 7), "demonstration"
PORTS = {1: ("Liaison", "1000M", 1.2), 2: ("Télé", "1000M", 6), 3: ("Console", "100M", .4), 4: ("", None, 0), 5: ("Imprimante", "100M", .05)}


def start(stop):
    """Lance la fausse page et fait avancer ses compteurs ; rend les réglages du switch."""
    n = {p: [10 ** 9 * p, 3 * 10 ** 8 * p] for p in PORTS}
    pages = {("GET", "/status.cgi"): status_page([(p, name, "Up" if speed else "Down", speed or "No Speed") for p, (name, speed, _) in PORTS.items()]),
             ("GET", "/portStatistics.cgi"): lambda f: stats_page([(p, *n[p], 0) for p in PORTS]),
             ("GET", "/switch_info.cgi"): (INFO % "GS105Ev2").replace("baie", "Switch salon").replace("02:00:5E:00:00:0A", MAC.upper()), ("GET", "/logout.cgi"): "bye"}
    s = http(Site(LOGIN % "GS105Ev2", pages, password=PASSWORD))

    def run():
        while not stop.wait(1):
            t = time.time()
            for p, (_, speed, k) in PORTS.items():
                for i in (0, 1):
                    n[p][i] += int(k * 125000 * (8 if i == (p == 1) else 1) * fake.wave(p, t, 6)) if speed else 0
        s.shutdown()
        s.server_close()
    threading.Thread(target=run, daemon=True).start()
    return {"salon": {"enabled": True, "name": "Switch salon", "host": "127.0.0.1", "port": s.server_port, "version": "web", "password": PASSWORD}}
