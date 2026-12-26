"""Modules de la démonstration : de faux Proxmox, Nginx Proxy Manager et Uptime Kuma, et des sondes avec un passé. Tout est inventé."""
import datetime, math, random, socket, threading, time
from . import fake

R = random.Random(11)
GO = 1 << 30
IP = lambda i: f"192.0.2.{10 + i}"
wave = lambda i, lo, hi: lo + (hi - lo) * (.5 + .5 * math.sin(time.time() / 47 + i * 1.7))

# numéro, sorte, nom, nœud, en marche, cœurs, mémoire, disque, appareil du faux réseau
GUESTS = [(100, "qemu", "domotique", "noeud-a", 1, 2, 4, 32, 8), (101, "qemu", "fichiers", "noeud-a", 1, 4, 8, 64, 1), (102, "lxc", "dns", "noeud-a", 1, 1, 1, 8, None),
          (103, "lxc", "proxy", "noeud-a", 1, 2, 2, 8, None), (104, "lxc", "supervision", "noeud-b", 1, 1, 1, 8, None), (105, "qemu", "essais", "noeud-b", 0, 4, 8, 80, None),
          (106, "lxc", "médias", "noeud-b", 1, 4, 6, 48, None)]
NODES = [("noeud-a", 16, 64, 480), ("noeud-b", 8, 32, 240)]


def proxmox(path):
    now, path = int(time.time()), path.split("?")[0].removeprefix("/api2/json")
    if path == "/cluster/resources":
        out = [{"type": "node", "node": n, "status": "online", "cpu": wave(i, .08, .42), "maxcpu": c, "mem": int(m * GO * wave(i + 3, .55, .7)), "maxmem": m * GO, "disk": d * GO // 5, "maxdisk": d * GO,
                "uptime": 86400 * (41 - 9 * i)} for i, (n, c, m, d) in enumerate(NODES)]
        for i, (v, kind, name, node, on, c, m, d, _) in enumerate(GUESTS):
            out.append({"type": kind, "vmid": v, "name": name, "node": node, "status": "running" if on else "stopped", "maxcpu": c, "maxmem": m * GO, "maxdisk": d * GO,
                        "cpu": wave(i, .02, .95 if v == 106 else .3) if on else 0, "mem": int(m * GO * wave(i + 5, .4, .8)) if on else 0, "disk": 0 if kind == "qemu" else int(d * GO * .4), "uptime": 86400 * 12 + i * 5000 if on else 0})
        for n, *_ in NODES:
            out.append({"type": "storage", "storage": "sauvegardes", "node": n, "shared": 1, "plugintype": "nfs", "status": "available", "disk": 3050 * GO, "maxdisk": 4000 * GO})
            out.append({"type": "storage", "storage": "local-zfs", "node": n, "shared": 0, "plugintype": "zfspool", "status": "available", "disk": (410 if n == "noeud-a" else 96) * GO, "maxdisk": 900 * GO})
        return {"data": out}
    if path.endswith("/config"):
        v = int(path.split("/")[4])
        dev = next((g[8] for g in GUESTS if g[0] == v), None)
        mac = fake.MAC(1, dev) if dev is not None else fake.MAC(9, v - 100)
        return {"data": {"net0": f"virtio={mac.upper()},bridge=vmbr0"}}
    if path == "/cluster/backup-info/not-backed-up":
        return {"data": [{"vmid": 105, "type": "qemu", "name": "essais"}]}
    node = path.split("/")[2]
    day = now - now % 86400 + 3 * 3600 - (86400 if now % 86400 < 3 * 3600 else 0)
    return {"data": [{"id": str(g[0]), "type": "vzdump", "starttime": day - 86400 * j + 240 * k, "endtime": day - 86400 * j + 240 * k + 200, "status": "job errors" if g[0] == 106 and not j else "OK"}
                     for j in range(3) for k, g in enumerate(GUESTS) if g[3] == node and g[0] != 105]}


def _in(days):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def npm(method, path, body):
    if path.startswith("/api/tokens"):
        return 200, {"token": "jeton-de-demonstration", "expires": "2099-01-01T00:00:00.000Z"}
    cert = lambda n, d: {"nice_name": n, "provider": "letsencrypt", "expires_on": _in(d)}
    rows = [("maison.example.org", "http", IP(8), 8123, 1, True, "", 62, 0), ("fichiers.example.org", "https", IP(1), 5001, 1, True, "", 62, 0), ("photos.example.org", "http", IP(1), 2283, 1, True, "", 9, 0),
            ("supervision.example.org", "http", "192.0.2.204", 3001, 1, True, "", 62, 1), ("essais.example.org", "http", "192.0.2.205", 8080, 0, None, "", None, 0),
            ("ancien.example.org", "http", "192.0.2.240", 80, 1, False, "host not found in upstream", -3, 0)]
    return 200, [{"id": i + 1, "domain_names": [d, "www." + d] if d.startswith("maison") else [d], "forward_scheme": s, "forward_host": h, "forward_port": p, "enabled": on, "ssl_forced": c is not None,
                  "access_list_id": a, "certificate_id": i + 1 if c is not None else 0, "certificate": cert(d, c) if c is not None else None, "meta": {"nginx_online": ok, "nginx_err": e or None}}
                 for i, (d, s, h, p, on, ok, e, c, a) in enumerate(rows)]


def kuma(path):
    out = []
    for i, (n, t, url, host, st, ms, up, cert) in enumerate([("Site public", "http", "https://www.example.org", "", 1, 84, .9991, 62), ("Messagerie", "port", "", "mail.example.org", 1, 31, .9987, None),
                                                          ("Boutique", "keyword", "https://boutique.example.org", "", 0, -1, .9421, 9), ("DNS secondaire", "dns", "", "dns2.example.org", 1, 12, 1, None),
                                                          ("Hébergement", "ping", "", "vps.example.org", 3, 18, .9978, None)], 1):
        l = f'monitor_id="{i}",monitor_name="{n}",monitor_type="{t}",monitor_url="{url or "https://"}",monitor_hostname="{host or "null"}",monitor_port="null"'
        out += [f"monitor_status{{{l}}} {st}", f"monitor_response_time{{{l}}} {ms if ms < 0 else round(ms * wave(i, .8, 1.3))}"]
        out += [f'monitor_uptime_ratio{{{l},window="{w}"}} {up}' for w in ("1d", "30d", "365d")]
        if cert:
            out.append(f"monitor_cert_days_remaining{{{l}}} {cert}")
    return "\n".join(out) + "\n"


def _listen(stop):
    """Un vrai port ouvert sur cette machine, pour que les sondes aient quelque chose à joindre."""
    s = socket.create_server(("127.0.0.1", 0))
    s.settimeout(1)

    def run():
        while not stop.is_set():
            try:
                s.accept()[0].close()
            except OSError:
                pass
        s.close()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]


def start(app, stop):
    port, web = _listen(stop), fake.serve(lambda path: {"ok": True})
    P = lambda name, dev=None, **k: {"name": name, "kind": "tcp", "target": "127.0.0.1", "port": port, "every": 20, "dev": fake.MAC(1, dev) if dev is not None else "", **k}
    checks = {"nas": P("NAS", 1), "maison": P("Serveur maison", 8), "portier": P("Portier vidéo", 9), "site": P("Page d'accueil", kind="http", target=web, port=0),
              "imprimante": P("Imprimante", 7, target="127.0.0.1", port=1, retries=1), "borne": P("Borne de recharge", 10, pause=True)}
    now = int(time.time())
    for n, (i, ms) in enumerate({"nas": 1.4, "maison": 2.1, "portier": 7, "site": 18, "imprimante": 5, "borne": 9}.items()):
        since = 2400 if i == "imprimante" else 0
        cuts = [(now - 86400 * d - 7200 * n, now - 86400 * d - 7200 * n + 420 * (n + 1)) for d in ((2, 5) if n % 2 else (4,))] if i != "nas" else []
        if since:
            cuts.append((now - since, now + 1))
        app.store.beat_add([(i, t, 0 if any(a <= t < b for a, b in cuts) else 1, None if any(a <= t < b for a, b in cuts) else round(ms * R.uniform(.8, 1.5) * (1 + .5 * math.sin(t / 14000)), 2))
                            for t in range(now - 7 * 86400, now - 20, 300)])
        app.store.beat_add([(i, t, 0 if any(a <= t < b for a, b in cuts) else 1, None if any(a <= t < b for a, b in cuts) else round(ms * R.uniform(.8, 1.5), 2)) for t in range(now - 3600 + 7, now - 20, 60)])
        for a, b in cuts:
            k = app.store.incident_open(i, a, "refused" if since else "timeout")
            if b < now:
                app.store.incident_close(k, b)
    app.conf.update({"monitors": checks, "proxmox": {"enabled": True, "url": fake.serve(proxmox), "token": "demo@pam!lecture=00000000-0000-0000-0000-000000000000"},
                     "npm": {"enabled": True, "url": fake.serve(npm), "user": "demo@example.org", "password": "mot-de-passe-de-demonstration"},
                     "kuma": {"enabled": True, "url": fake.serve(kuma), "key": "cle-de-demonstration"}})
