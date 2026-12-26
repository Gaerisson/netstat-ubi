"""Démonstration sans matériel : python -m demo  puis http://localhost:8095

Tout tourne sur cette machine avec un réseau inventé (voir fake.py). Rien n'est envoyé ailleurs."""
import io, json, os, random, sys, tempfile, threading, time
from app.store import VOL
from . import fake, modules, packets, switch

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
            ("wan_switch", "warn", 8.98, 0, {"name": "ISP 2"}), ("burst", "warn", 3, 2, {"value": 812})]
    with app.store.dblock, app.store.db:
        for kind, sev, h, mins, d in past:
            app.store.db.execute("insert into alert(kind,sev,dev,data,t,end) values(?,?,?,?,?,?)", (kind, sev, "", json.dumps(d), int((now - h * 3600) * 1000), int((now - h * 3600 + mins * 60) * 1000)))
    meas = []
    for m in range(int(now // 60) - 7 * 1440, int(now // 60)):
        t = m * 60
        gw, *_ = net.devices(t)
        meas += [("cpu", m, float(gw["system-stats"]["cpu"])), ("mem", m, float(gw["system-stats"]["mem"])), ("temp", m, gw["temperatures"][0]["value"]), ("clients", m, 17 + round(3 * fake.wave(1, t)))]
        for k, w in (("WAN", "wan1"), ("WAN2", "wan2")):
            meas += [(f"down:{k}", m, gw[w]["rx_bytes-r"] / 125000), (f"up:{k}", m, gw[w]["tx_bytes-r"] / 125000), (f"lat:{k}", m, gw[w]["latency"])]
    with app.store.dblock, app.store.db:
        app.store.db.executemany("insert or replace into metric values(?,?,?)", meas)


def main():
    data = tempfile.mkdtemp(prefix="netstat-ubi-demo-")
    with open(os.path.join(data, "dbip-country-lite.csv"), "w", encoding="utf8") as f:
        f.write(fake.GEO)
    net, dns, stop = fake.Net(), fake.Dns(), threading.Event()
    unifi, adguard = fake.serve(net.handle), fake.serve(dns.reply)
    env = {"WEB_PORT": os.environ.get("WEB_PORT", "8095"), "SYSLOG_PORT": os.environ.get("SYSLOG_PORT", "5514")}
    from app import sources
    from app.server import App, make
    sources.is_lan = lambda ip: ip.startswith("192.0.2.")     # Python range ces adresses d'exemple parmi les privées
    app = App(env, data)
    app.conf.update({"syslog": {"senders": ["127.0.0.1"]}})
    if not SETUP:
        app.conf.update({"unifi": {"enabled": True, "url": unifi, "key": "cle-de-demonstration"}, "adguard": {"enabled": True, "url": adguard},
                         "devices": {ip: {"lan": True} for ip in fake.LOCAL}})
        app.conf.update({"switches": switch.start(stop)})
        app.conf.d["setup"] = True
        app.conf.set_code(CODE)
        app.conf.update({"actions": {"enabled": True, "key": "cle-d-ecriture-de-demonstration"}})
        history(app, net)
        modules.start(app, stop)
        app.conf.update({"packets": {"enabled": True}})
        d = packets.scene(int((time.time() - 90) * 1e6))
        app.capture.open(io.BytesIO(d).read, len(d), False, "demonstration.pcapng")
    app.reload()
    srv = make(app, "127.0.0.1")
    app.start()
    threading.Thread(target=fake.traffic, args=(net, dns, app.sysport, stop), daemon=True).start()
    print(f"Démonstration : http://localhost:{app.port}   (Ctrl+C pour arrêter)" + ("" if SETUP else f"\nCode d'action : {CODE}"), flush=True)
    if SETUP:
        print(f"À saisir dans l'assistant : UniFi {unifi} (clé au choix), AdGuard {adguard}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    stop.set()
    app.close()


if __name__ == "__main__":
    main()
