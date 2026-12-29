"""Vérification de sécurité inventée : aucun appareil n'est sollicité, les résultats sont écrits ici."""
import ipaddress, random, time

NET = "192.0.2.0/24"
DAY = 86400
OPEN = {10: [22], 11: [22, 80, 139, 443, 445], 15: [8080], 17: [80, 443], 18: [22, 80, 443, 6379], 19: [80, 443, 554], 20: [80], 21: [80], 26: [80]}
LOGIN, SECURE = {11: [80, 443], 18: [80, 443], 19: [80, 443], 21: [80]}, (11, 18, 19)


def probe(ip, pace=None, wait=3):
    n = int(ip.rsplit(".", 1)[1])
    time.sleep(wait)                 # assez long pour voir l'avancement
    return {"up": n not in (22, 29), "open": OPEN.get(n, []), "login": LOGIN.get(n, []), "secure": n in SECURE, "fail": [],
            "old": {"443": ["1.0", "1.1"]} if n == 11 else {}, "expired": {"443": 40} if n == 19 else {}}


def start(app, mac):
    """Un passage d'il y a deux jours, un mois de note, puis des vérifications à la demande."""
    from app.audit import merge
    from app.auditor import GATE, RUN
    from app.modules import scan
    scan.PRIVATE = [*scan.PRIVATE, ipaddress.ip_network(NET)]      # plage d'exemple, refusée sur une vraie installation
    a, st, now, R = app.auditor, app.store, time.time(), random.Random(4)
    a.checks.probe, a.upnp = probe, lambda *x, **k: ""
    app.conf.update({"audit": {"nets": [NET]}})
    for i in range(17):
        r = {**probe(f"192.0.2.{i + 10}", wait=0), "up": True}
        old = merge({}, {**r, "open": [p for p in r["open"] if p != 6379]}, now - 9 * DAY)      # le port 6379 s'ouvre ensuite
        st.check_put(mac(1, i), {**merge(old, r, now - 2 * DAY), "prev": {"t": int(now - 9 * DAY), "open": old["open"]}})
    st.check_put(GATE, {"upnp": ""}); st.check_put(RUN, {"at": int(now - 2 * DAY), "n": 17})
    with st.dblock, st.db:
        st.db.executemany("insert or replace into metric values(?,?,?)", [("score", int(now // 60) - h * 60, max(0, h * 40 // 720 + R.randint(-2, 2))) for h in range(1, 720)])
