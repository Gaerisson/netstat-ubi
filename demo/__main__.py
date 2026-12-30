"""Démonstration sans matériel : python -m demo  puis http://localhost:8095

Tout tourne sur cette machine avec un réseau inventé (voir fake.py). Rien n'est envoyé ailleurs."""
import io, json, os, random, sys, tempfile, threading, time
from app.store import VOL
from . import checks, fake, modules, packets, switch, web

sys.stdout.reconfigure(encoding="utf-8")
SETUP = "--setup" in sys.argv     # montre l'assistant de premier démarrage au lieu du réseau déjà réglé


CODE = "123456"         # code d'action de la démonstration


def history(app, net, hours=24):
    """Remplit les dernières 24 h, pour que les graphiques aient quelque chose à montrer dès l'ouverture."""
    now, rows, R = time.time(), [], random.Random(3)
    for i in range(16000):
        t = now - 20 - (R.random() ** 1.6) * hours * 3600
        if R.random() > fake.wave(2, t) + .25:
            continue
        s, b, src, dst, p, pr, rule, wan, dom = fake.connection()
        cc = app.geo.get(src if s == "in" else dst)
        rows.append(dict(t=int(t * 1000), r=int(t * 1000), k="fw", s=s, b=b, src=src, sp=0, dst=dst, p=p, pr=pr, rule=rule, z="", redir=0, dom=dom, sure=1, ms=None, cc=cc, w=f"eth{8 + wan}"))
        if dom:
            ad = R.random() < .2
            rows.append(dict(t=int(t * 1000) - 30, r=int(t * 1000), k="dns", s="dns", b=int(ad), src=src, sp=0, dst="", p=53, pr="UDP", rule="dns:list" if ad else "dns:ok", z="", redir=0,
                             dom=R.choice(fake.ADS) if ad else dom, sure=1, ms=round(R.uniform(.3, 26), 1), cc="", w=""))
    for e in sorted(rows, key=lambda e: e["t"]):
        app.store.add(e)
    for i in range(hours, 168):                      # jours précédents : seulement les totaux par heure
        t, w = now - i * 3600, fake.wave(2, now - i * 3600)
        for k, b, n in (("fw", 0, 420), ("fw", 1, 160), ("dns", 0, 340), ("dns", 1, 70)):
            app.store.hour[(int(t // 3600), k, b)] = int(n * w * R.uniform(.6, 1.4)) + 3
    for m in range(int(now - 7 * 86400) // VOL, int(now) // VOL):       # volumes des 7 derniers jours
        for i, d in enumerate(fake.DEVICES):
            n = d[4] * fake.wave(i, m * VOL, 3) * 125000 * VOL * R.uniform(.05, .5)
            app.store._vol((m, fake.MAC(1, i)), int(n), int(n * (4 if "Portier" in d[0] else .09)))
    app.store.flush(True)
    past = [("new_dev", "info", 61, 0, {"name": "Aspirateur", "ip": "192.0.2.25"}), ("wan_lat", "warn", 30, 7, {"name": "ISP 2", "value": 142}), ("wan_down", "bad", 9, 4, {"name": "ISP 1"}),
            ("wan_switch", "warn", 8.98, 0, {"name": "ISP 2"}), *[("mon_down", "warn", 27 + i * 1.1, 3, {"name": "Imprimante"}) for i in range(5)], ("burst", "warn", 3, 2, {"value": 812})]
    with app.store.dblock, app.store.db:
        for kind, sev, h, mins, d in past:
            app.store.db.execute("insert into alert(kind,sev,dev,data,t,end) values(?,?,?,?,?,?)", (kind, sev, "", json.dumps(d), int((now - h * 3600) * 1000), int((now - h * 3600 + mins * 60) * 1000)))
    seen = [("scan", "198.51.100.9", "warn", 6, .4, 214, {"count": 46, "ports": [21, 22, 23, 80, 443, 445, 2222, 3389, 5060, 8080], "open": [443], "way": "in"}),
            ("sweep", "198.51.100.70", "info", 15, .2, 61, {"count": 22, "port": 23, "open": [], "way": "in"}),
            ("inner", "192.0.2.23", "bad", 2, .3, 38, {"count": 24, "port": 445, "open": [445], "way": "lan"}),
            ("risky", "192.0.2.25", "warn", 4, .1, 3, {"dst": "198.51.100.44", "port": 23, "dom": "", "cc": app.geo.get("198.51.100.44"), "why": "3clear", "name": "198.51.100.44:23"}),
            ("c2", "192.0.2.23", "bad", 1, .4, 6, {"name": "198.51.100.77", "dst": "198.51.100.77", "dom": "", "port": 443, "blocked": 0, "missing": 0, "list": "feodo", "why": "QakBot", "date": time.strftime("%Y-%m-%d")}),
            ("malware", "192.0.2.25", "warn", 3, .1, 2, {"name": "telechargement.example", "dst": "", "dom": "telechargement.example", "port": 53, "blocked": 1, "missing": 0, "list": "urlhaus", "why": "malware_download", "date": time.strftime("%Y-%m-%d")}),
            ("beacon", "192.0.2.25", "warn", 5, 3, 1, {"name": "relais.example", "dst": "relais.example", "port": 443, "every": 600, "count": 36})]
    for i in range(24):      # bruit de fond d'Internet : des robots, tous bloqués
        a = f"{('198.51.100', '203.0.113')[i % 2]}.{100 + i * 3}"
        seen.append(("ips", a, "info", 1 + i * 5, .1, 1 + i % 4, {"name": "ET SCAN Suspicious inbound", "dst": "", "port": (23, 22, 3389, 8080)[i % 4], "blocked": 1, "way": "in"}) if i % 3 else ("scan", a, "info", 1 + i * 5, .2, 12 + i, {"count": 12 + i, "ports": [22, 23, 445, 3389, 5900], "open": [], "way": "in"}))
    for kind, src, sev, h, long, n, d in seen:
        app.store.threat_put({"i": None, "kind": kind, "src": src, "sev": sev, "first": int((now - h * 3600) * 1000), "last": int((now - (h - long) * 3600) * 1000), "n": n, "data": d, "done": 0})
    app.threat_n = app.store.threat_count()
    meas = []
    for m in range(int(now // 60) - 7 * 1440, int(now // 60)):
        t = m * 60
        gw, *_ = net.devices(t)
        meas += [("cpu", m, float(gw["system-stats"]["cpu"])), ("mem", m, float(gw["system-stats"]["mem"])), ("temp", m, gw["temperatures"][0]["value"]), ("clients", m, 17 + round(3 * fake.wave(1, t)))]
        for k, w in (("WAN", "wan1"), ("WAN2", "wan2")):
            meas += [(f"down:{k}", m, gw[w]["rx_bytes-r"] / 125000), (f"up:{k}", m, gw[w]["tx_bytes-r"] / 125000), (f"lat:{k}", m, gw[w]["latency"])]
        if t > now - 86400 * 2:
            for a, mac in enumerate((fake.AP1, fake.AP2)):
                meas.append((f"apn:{mac}", m, 5 + round(3 * fake.wave(a, t))))
                for b, (band, busy, noise, again) in enumerate((("2.4", 46, 22, 9.4), ("5", 18, 3, 2.1), ("6", 20, 3, 2.1))[:3 - a]):
                    meas += [(f"{k}:{mac}:{band}", m, round(v * (.6 + .6 * fake.wave(a * 3 + b, t, 8)), 1)) for k, v in (("apu", busy), ("api", noise), ("apr", again))]
    with app.store.dblock, app.store.db:
        app.store.db.executemany("insert or replace into metric values(?,?,?)", meas)


def main():
    data = tempfile.mkdtemp(prefix="netstat-ubi-demo-")
    with open(os.path.join(data, "dbip-country-lite.csv"), "w", encoding="utf8") as f:
        f.write(fake.GEO)
    net, dns, stop = fake.Net(), fake.Dns(), threading.Event()
    unifi, adguard = fake.serve(net.handle), fake.serve(dns.reply)
    env = {"WEB_PORT": os.environ.get("WEB_PORT", "8095"), "SYSLOG_PORT": os.environ.get("SYSLOG_PORT", "5514")}
    from app import alerts, sources
    from app.server import App, make
    sources.is_lan = lambda ip: ip.startswith("192.0.2.")     # Python range ces adresses d'exemple parmi les privées
    alerts.TELEGRAM = fake.serve(fake.telegram)      # aucun message ne quitte la démonstration
    app = App(env, data)
    app.images.fetch = fake.picture     # dessinées ici : la démonstration n'interroge aucun site
    app.conf.update({"syslog": {"senders": ["127.0.0.1"]}})
    if not SETUP:
        app.conf.update({"unifi": {"enabled": True, "url": unifi, "key": "cle-de-demonstration"}, "adguard": {"enabled": True, "url": adguard},
                         "devices": {ip: {"lan": True} for ip in fake.LOCAL}})
        app.conf.update({"switches": {**switch.start(stop), **web.start(stop)}})
        app.conf.update({"plan": {"ranges": {"srv": {"name": "Serveurs", "from": "192.0.2.10", "to": "192.0.2.19", "types": ["server", "nas", "desktop"]},
                                             "obj": {"name": "Objets", "from": "192.0.2.60", "to": "192.0.2.79", "types": ["iot", "camera", "tv", "printer"]}}}})
        app.conf.d["setup"] = True
        app.conf.set_code(CODE)
        app.conf.update({"actions": {"enabled": True, "key": "cle-d-ecriture-de-demonstration"}})
        history(app, net)
        modules.start(app, stop)
        checks.start(app, fake.MAC)
        app.conf.update({"packets": {"enabled": True}})
        d = packets.scene(int((time.time() - 90) * 1e6))
        app.capture.open(io.BytesIO(d).read, len(d), False, "demonstration.pcapng")
    app.reload()
    srv = make(app, "127.0.0.1")
    app.start()
    threading.Thread(target=fake.traffic, args=(net, dns, app.sysport, stop), daemon=True).start()
    print(f"Démonstration : http://localhost:{app.port}   (Ctrl+C pour arrêter)" + ("" if SETUP else f"\nCode d'action : {CODE}"), flush=True)
    if SETUP:
        near = {"192.168.9.1": ("unifi", unifi, "Passerelle de démonstration"), "192.168.9.2": ("adguard", adguard, "")}
        app.detect.probe = lambda ip, ports=None: {"ip": ip, "found": [dict(zip(("src", "url", "name"), near[ip]))]} if ip in near else None
        print("La recherche de l'assistant répond sur le réseau 192.168.9.0/24.")
        print(f"À saisir dans l'assistant : UniFi {unifi} (clé au choix), AdGuard {adguard}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    stop.set()
    app.close()


if __name__ == "__main__":
    main()
