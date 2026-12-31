"""Modules de la démonstration : de faux Proxmox, Nginx Proxy Manager et Uptime Kuma, et des sondes avec un passé. Tout est inventé."""
import datetime, ipaddress, json, math, random, socket, threading, time
from app.modules import tools
from . import fake
from .broker import Broker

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
    if path.endswith("/get-osinfo"):
        return {"data": {"result": {"pretty-name": "Debian GNU/Linux 13 (trixie)", "id": "debian"}}}
    if path.endswith("/status") and path.count("/") == 3:
        i = path.split("/")[2] == "noeud-b"
        return {"data": {"pveversion": "pve-manager/9.1.4/0000", "current-kernel": {"release": "6.17.4-1-pve"}, "loadavg": [f"{wave(i, .4, 2.6):.2f}", "1.1", "0.9"], "cpuinfo": {"model": "Intel N305" if i else "AMD Ryzen 7 5700G"}}}
    if path.endswith("/config"):
        v = int(path.split("/")[4])
        dev = next((g[8] for g in GUESTS if g[0] == v), None)
        mac = fake.MAC(1, dev) if dev is not None else fake.MAC(9, v - 100)
        return {"data": {"net0": f"virtio={mac.upper()},bridge=vmbr0", "agent": "1", "ostype": "debian"}}
    if path == "/cluster/backup-info/not-backed-up":
        return {"data": [{"vmid": 105, "type": "qemu", "name": "essais"}]}
    node = path.split("/")[2]
    day = now - now % 86400 + 3 * 3600 - (86400 if now % 86400 < 3 * 3600 else 0)
    return {"data": [{"id": str(g[0]), "type": "vzdump", "starttime": day - 86400 * j + 240 * k, "endtime": day - 86400 * j + 240 * k + 200, "status": "job errors" if g[0] == 106 and not j else "OK"}
                     for j in range(3) for k, g in enumerate(GUESTS) if g[3] == node and g[0] != 105]}


def _in(days):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


OFF, BOX = set(), {}         # domaines suspendus et conteneurs changés d'état pendant la démonstration


def npm(method, path, body):
    if path.startswith("/api/tokens"):
        return 200, {"token": "jeton-de-demonstration", "expires": "2099-01-01T00:00:00.000Z"}
    if method == "POST" and path.endswith(("/enable", "/disable")):
        kind, i, verb = path.rsplit("/", 3)[1:]
        (OFF.discard if verb == "enable" else OFF.add)((kind, int(i)))
        return 200, True
    cert = lambda n, d: {"nice_name": n, "provider": "letsencrypt", "expires_on": _in(d)}
    now = lambda n, d, i, l="letsencrypt": {"id": i, "nice_name": n, "provider": l, "domain_names": [n], "expires_on": _in(d), "meta": {}}
    up = {"enabled": 1, "meta": {"nginx_online": True}}
    more = {"redirection-hosts": [{"id": 1, "domain_names": ["ancien-site.example.org"], "forward_http_code": 301, "forward_scheme": "https", "forward_domain_name": "maison.example.org", "preserve_path": 1, "ssl_forced": 1, "certificate_id": 1, **up}],
            "streams": [{"id": 1, "incoming_port": 25565, "forwarding_host": IP(8), "forwarding_port": 25565, "tcp_forwarding": 1, "udp_forwarding": 0, "certificate_id": 0, **up}, {"id": 2, "incoming_port": 51820, "forwarding_host": IP(1), "forwarding_port": 51820, "tcp_forwarding": 0, "udp_forwarding": 1, "certificate_id": 0, **up}],
            "dead-hosts": [{"id": 1, "domain_names": ["ferme.example.org"], "certificate_id": 0, **up}],
            "access-lists": [{"id": 1, "name": "Famille", "satisfy_any": 1, "pass_auth": 0}],
            "certificates": [now("maison.example.org", 62, 1), now("fichiers.example.org", 62, 2), now("photos.example.org", 9, 3), now("supervision.example.org", 62, 4), now("ancien.example.org", -3, 6), now("boutique.example.org", 40, 9, "other")]}
    if (k := path.split("?")[0].rsplit("/", 1)[-1]) in more:
        return 200, [{**x, "enabled": 0} if (k, x["id"]) in OFF else x for x in more[k]]
    rows = [("maison.example.org", "http", IP(8), 8123, 1, True, "", 62, 0), ("fichiers.example.org", "https", IP(1), 5001, 1, True, "", 62, 0), ("photos.example.org", "http", IP(1), 2283, 1, True, "", 9, 0),
            ("supervision.example.org", "http", "192.0.2.204", 3001, 1, True, "", 62, 1), ("essais.example.org", "http", "192.0.2.205", 8080, 0, None, "", None, 0),
            ("ancien.example.org", "http", "192.0.2.240", 80, 1, False, "host not found in upstream", -3, 0)]
    return 200, [{"id": i + 1, "domain_names": [d, "www." + d] if d.startswith("maison") else [d], "forward_scheme": s, "forward_host": h, "forward_port": p, "enabled": 0 if ("proxy-hosts", i + 1) in OFF else on, "ssl_forced": c is not None,
                  "access_list_id": a, "certificate_id": i + 1 if c is not None else 0, "certificate": cert(d, c) if c is not None else None, "meta": {"nginx_online": ok, "nginx_err": e or None}}
                 for i, (d, s, h, p, on, ok, e, c, a) in enumerate(rows)]


def frp(path):
    if path == "/api/serverinfo":
        return {"version": "0.61.0", "bindPort": 7000, "vhostHTTPPort": 8080, "vhostHTTPSPort": 8443, "subdomainHost": "", "tlsForce": False, "clientCounts": 2, "curConns": 5, "totalTrafficIn": 3 * GO, "totalTrafficOut": 11 * GO}
    p = lambda n, on, c, i, o, **k: {"name": n, "conf": k, "status": "online" if on else "offline", "curConns": c, "todayTrafficIn": i, "todayTrafficOut": o, "lastStartTime": "12-20 08:12:03", "lastCloseTime": ""}
    return {"proxies": {"tcp": [p("ssh-atelier", 1, 1, 4_100_000, 9_800_000, remotePort=6022), p("jeu", 0, 0, 0, 0, remotePort=25565)], "udp": [p("vocal", 1, 2, 61_000_000, 58_000_000, remotePort=9987)],
                        "https": [p("galerie", 1, 2, 12_000_000, 740_000_000, customDomains=["galerie.example.org"])]}.get(path.rsplit("/", 1)[-1], [])}


def portainer(method, path, body):
    p, now = path.split("?")[0].split("/"), int(time.time())
    if "containers" in p and method == "POST":
        BOX[p[-2][:12]] = (p[-1] != "stop", now)
        return 204, ""
    if p[-1] == "logs":
        say = ["GET /api/health 200", "tâche planifiée terminée en 42 ms", "GET / 200", "client reconnecté", "cache vidé : 118 entrées"]
        return 200, "".join(f"{datetime.datetime.fromtimestamp(now - 37 * k, datetime.timezone.utc):%Y-%m-%dT%H:%M:%S}Z {say[k % 5]}\n" for k in range(60, 0, -1))
    if p[-1] == "json" and "distribution" in p:
        return 200, {"Descriptor": {"digest": "sha256:" + ("neuve" if "photos" in path or "synchro" in path else "actuelle")}}
    return 200, _portainer(path)


def _portainer(path):
    if path == "/api/status":
        return {"Version": "2.21.4"}
    if path == "/api/endpoints":
        return [{"Id": 1, "Name": "serveur-maison", "Type": 1, "Status": 1, "PublicURL": IP(8), "URL": "unix:///var/run/docker.sock"}, {"Id": 2, "Name": "nas", "Type": 2, "Status": 1, "PublicURL": "", "URL": f"tcp://{IP(1)}:9001"},
                {"Id": 3, "Name": "vps", "Type": 4, "Status": 2, "PublicURL": "", "URL": "tcp://203.0.113.250:9001"}]
    def box(i, name, image, stack, *ports, state="running", since="Up 12 days"):
        if (o := BOX.get(f"{i:012x}")):       # un clic de la démonstration l'emporte
            state, since = ("running", f"Up {int(time.time()) - o[1]} seconds") if o[0] else ("exited", "Exited (0) 1 second ago")
        return {"Id": f"{i:012x}" + "0" * 52, "ImageID": f"sha256:{i}", "Names": ["/" + name], "Image": image, "State": state, "Status": since, "Labels": {"com.docker.compose.project": stack} if stack else {},
                "Ports": [{"IP": ip, "PrivatePort": to, "PublicPort": p, "Type": t} for ip, p, to, t in ports]}
    every = "0.0.0.0"
    if path.endswith("/docker/info"):
        nas = path.split("/")[3] == "2"
        return {"Name": "nas" if nas else "serveur-maison", "OperatingSystem": "Synology DSM 7.3" if nas else "Debian GNU/Linux 13 (trixie)", "KernelVersion": "5.10.55" if nas else "6.12.48-amd64", "Architecture": "x86_64",
                "NCPU": 4 if nas else 8, "MemTotal": (8 if nas else 32) * GO, "ServerVersion": "24.0.2" if nas else "29.1.3"}
    if "/images/json" in path:
        return [{"Id": f"sha256:{i}", "RepoDigests": ["exemple@sha256:actuelle"]} for i in range(1, 7)]
    return {"1": [box(1, "domotique", "exemple/domotique:2026.12", "maison", (every, 8123, 8123, "tcp"), since="Up 12 days (healthy)"), box(2, "base", "postgres:17", "maison", ("127.0.0.1", 5432, 5432, "tcp")),
                  box(3, "photos", "exemple/photos:1.9", "photos", (every, 2283, 2283, "tcp"), since="Up 3 hours (unhealthy)"), box(4, "essai", "nginx:1.27", "", state="exited", since="Exited (0) 5 days ago")],
            "2": [box(5, "sauvegarde", "exemple/sauvegarde:3", "outils", (every, 9443, 9443, "tcp")), box(6, "synchro", "exemple/synchro:1", "outils", (every, 22000, 22000, "udp"))]}.get(path.split("/")[3], [])


def _ticks(i, cores, lo, hi, idle, busy, line):
    """Compteurs de processeur depuis le démarrage : leur écart entre deux lectures donne l'occupation voulue."""
    t = time.time()
    used = lo * t + (hi - lo) * (t / 2 - 23.5 * math.cos(t / 47 + i * 1.7))       # intégrale de wave()
    return "".join(line % (c, idle, t - used) + line % (c, busy, used) for c in range(cores))


def _moved(period, lo, hi):
    """Compteur d'octets dont l'écart entre deux lectures ondule entre lo et hi octets par seconde."""
    t = time.time()
    return int(lo * t + (hi - lo) * (t / 2 - period * 30 * math.cos(t / period / 60)))


def windows(method, path, body):
    return 200, _ticks(2, 12, .05, .7, "idle", "user", 'windows_cpu_time_total{core="0,%d",mode="%s"} %.3f\n') + f"""windows_os_info{{product="Windows 11 Pro",version="10.0.26200",build_number="26200",revision="7462"}} 1
windows_os_hostname{{hostname="ATELIER"}} 1
windows_system_boot_time_timestamp {time.time() - 86400 * 3 - 5000:.0f}
windows_system_processes 268
windows_cpu_logical_processor 12
windows_memory_physical_total_bytes {32 * GO}
windows_memory_available_bytes {int(32 * GO * wave(4, .3, .6))}
windows_logical_disk_size_bytes{{volume="C:"}} {930 * GO}
windows_logical_disk_free_bytes{{volume="C:"}} {212 * GO}
windows_logical_disk_size_bytes{{volume="D:"}} {1860 * GO}
windows_logical_disk_free_bytes{{volume="D:"}} {130 * GO}
windows_os_reboot_required{{reason="windows_update"}} 1
windows_net_bytes_received_total{{nic="Intel(R) Ethernet Controller I226-V"}} {_moved(7, 2e5, 9e6)}
windows_net_bytes_sent_total{{nic="Intel(R) Ethernet Controller I226-V"}} {_moved(5, 1e5, 2e6)}
windows_thermalzone_temperature_celsius{{name="TZ00"}} {wave(6, 41, 58):.1f}
windows_pagefile_limit_bytes{{file="C:\\pagefile.sys"}} {5 * GO}
windows_pagefile_free_bytes{{file="C:\\pagefile.sys"}} {4 * GO}
windows_service_info{{name="gupdate",display_name="Exemple Update Service"}} 1
windows_service_start_mode{{name="gupdate",start_mode="auto"}} 1
windows_service_state{{name="gupdate",state="stopped"}} 1
"""


def linux(method, path, body):
    return 200, _ticks(6, 4, .03, .35, "idle", "user", 'node_cpu_seconds_total{cpu="%d",mode="%s"} %.3f\n') + f"""node_uname_info{{machine="x86_64",nodename="nas",release="5.10.55",sysname="Linux"}} 1
node_os_info{{pretty_name="Synology DSM 7.3"}} 1
node_boot_time_seconds {time.time() - 86400 * 64:.0f}
node_cpu_info{{cpu="0",model_name="AMD Ryzen R1600"}} 1
node_load1 {wave(3, .2, 1.4):.2f}
node_memory_MemTotal_bytes {8 * GO}
node_memory_MemAvailable_bytes {int(8 * GO * wave(5, .35, .5))}
node_filesystem_size_bytes{{device="/dev/md2",fstype="btrfs",mountpoint="/volume1"}} {7200 * GO}
node_filesystem_avail_bytes{{device="/dev/md2",fstype="btrfs",mountpoint="/volume1"}} {1900 * GO}
node_network_receive_bytes_total{{device="eth0"}} {_moved(9, 4e5, 3e7)}
node_network_transmit_bytes_total{{device="eth0"}} {_moved(6, 9e5, 1.8e7)}
node_hwmon_temp_celsius{{chip="cpu",sensor="temp1"}} {wave(8, 38, 49):.1f}
node_memory_SwapTotal_bytes {2 * GO}
node_memory_SwapFree_bytes {int(1.7 * GO)}
node_systemd_unit_state{{name="photos-index.service",state="failed"}} 1
"""


KGROUPS = [("Sites et courrier", ((1, "Site public", "http"), (2, "Messagerie", "port"), (3, "Boutique", "keyword"))), ("Infrastructure", ((4, "DNS secondaire", "dns"), (5, "Hébergement", "ping")))]


def _status(path):
    if "heartbeat" not in path:
        return {"config": {"slug": "maison", "title": "État des services", "description": ""}, "incident": None, "maintenanceList": [],
                "publicGroupList": [{"id": i, "name": n, "weight": i, "monitorList": [{"id": k, "name": m, "type": t} for k, m, t in l]} for i, (n, l) in enumerate(KGROUPS, 1)]}
    now, last = int(time.time()) // 60 * 60, {3: 0, 5: 3}
    one = lambda i, k: last.get(i, 1) if k < 6 else 0 if (i, k // 3) in ((2, 11), (4, 20)) else 1
    stamp = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")
    return {"heartbeatList": {str(i): [{"status": one(i, k), "time": stamp(now - 60 * k), "msg": "", "ping": None if one(i, k) != 1 else 20 + 9 * i + (k * 7 + i) % 13} for k in range(99, -1, -1)] for i in range(1, 6)},
            "uptimeList": {"1_24": .9991, "2_24": .9987, "3_24": .9421, "4_24": 1, "5_24": .9978}}


def kuma(path):
    if path.startswith("/api/status-page/"):
        return _status(path)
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


def status(level="none", *inc, parts=()):
    """Page d'état publique inventée."""
    t = lambda h: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - h * 3600))
    d = {"status": {"indicator": level, "description": "Demo"}, "components": [{"name": p, "status": "partial_outage"} for p in parts],
         "incidents": [{"name": n, "impact": level, "started_at": t(h), "shortlink": "https://example.org/incident"} for n, h in inc]}
    return lambda path: d


def _ping(ip, halt, o):
    got, n = [], o.get("count", 10)
    for i in range(n):
        if halt.wait(.25):
            break
        ms = None if R.random() < .08 else round(R.uniform(.6, 3.4), 2)
        got += [ms] if ms else []
        yield {"n": i + 1, "ms": ms, "error": "" if ms else "timeout"}
    sent = i + 1
    return {"sent": sent, "got": len(got), "loss": round(100 * (sent - len(got)) / sent, 1), "min": min(got, default=None), "max": max(got, default=None),
            "avg": round(sum(got) / len(got), 2) if got else None, "jitter": .7 if len(got) > 1 else None}


def _trace(ip, halt, o):
    hops = [("192.0.2.1", .6), ("198.51.100.1", 2.1), (None, None), ("203.0.113.9", 8.4), (ip, 9.2)]
    for i, (who, ms) in enumerate(hops):
        halt.wait(.4)
        yield {"ttl": i + 1, "ip": who, "ms": ms}
    return {"hops": len(hops), "end": True}


def _dns(ip, halt, o):
    for i, s in enumerate(o["servers"]):
        halt.wait(.3)
        yield {"server": s, "ms": 1.4 + 9 * i, "error": "", "records": [{"type": o.get("type", "A"), "data": "203.0.113.80" if i else "0.0.0.0", "ttl": 300}]}
    return {"same": len(o["servers"]) < 2}


def _ports(ip, halt, o):
    for p, kind, title, server, txt in ((22, "", "", "", "SSH-2.0-OpenSSH_9.6"), (80, "http", "Fichiers", "nginx", ""), (443, "https", "Fichiers", "nginx", ""), (445, "", "", "", "")):
        halt.wait(.4)
        yield {"port": p, "kind": kind, "title": title, "server": server, "text": txt}
    return {"tried": 45, "open": 4}


def _wake(ip, halt, o):
    for i in range(4):
        halt.wait(.8)
        yield {"n": i + 1, "ok": i == 3}
    return {"before": False, "awake": True}


def _speed(ip, halt, o):
    n, secs = 0, o.get("secs", 10)
    for i in range(secs):
        if halt.wait(.5):
            break
        b = round(R.uniform(2.2e9, 2.36e9))
        n += b // 8
        yield {"t": i + 1, "bps": b}
    return {"bytes": n, "secs": i + 1, "bps": round(n * 8 / (i + 1)), "again": 3, "reverse": bool(o.get("reverse"))}


def start(app, stop):
    tools.PRIVATE = (*tools.PRIVATE, ipaddress.ip_network("192.0.2.0/24"))  # le faux réseau compte comme local
    app.tools.kinds = {"ping": _ping, "trace": _trace, "dns": _dns, "ports": _ports, "wake": _wake, "speed": _speed}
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
    said = {"www.cloudflarestatus.com": status("minor", ("Latence élevée sur une partie de l'Europe", 3), parts=("Paris", "Marseille")),
            "discordstatus.com": status("major", ("Messages envoyés avec retard", 1.2), parts=("API", "Voix", "Notifications"))}
    app.fetch["outages"] = lambda url: said.get(url.split("//")[1], status())(url)
    today = time.strftime("%Y-%m-%d")
    listed = {"feodo": json.dumps([{"ip_address": "45.66.77.88", "malware": "QakBot", "last_online": today}]),
              "drop4": "\n".join(json.dumps(x) for x in ({"cidr": "45.143.200.0/22", "sblid": "SBL000001", "rir": "ripencc"}, {"type": "metadata", "records": 1})),
              "drop6": "\n".join(json.dumps(x) for x in ({"cidr": "2a0e:b107::/32", "sblid": "SBL000002", "rir": "ripencc"}, {"type": "metadata", "records": 1}))}
    app.fetch["intel"] = lambda name, key: listed[name].encode()
    app.conf.update({"mqtt": {"enabled": True, "host": "127.0.0.1", "port": Broker("demo", "mot-de-passe-de-demonstration").port, "user": "demo", "password": "mot-de-passe-de-demonstration"},
                     "intel": {"enabled": True}, "monitors": checks, "machines": {"atelier": {"enabled": True, "name": "Poste atelier", "url": fake.serve(windows)}, "nas": {"enabled": True, "name": "NAS", "url": fake.serve(linux)}}, "proxmox": {"pve": {"enabled": True, "name": "Salon", "url": fake.serve(proxmox), "token": "demo@pam!lecture=00000000-0000-0000-0000-000000000000"},
                                 "labo": {"enabled": True, "name": "Labo", "url": fake.serve(proxmox), "token": "labo@pam!lecture=00000000-0000-0000-0000-000000000000"}},
                     "npm": {"enabled": True, "url": fake.serve(npm), "user": "demo@example.org", "password": "mot-de-passe-de-demonstration"},
                     "frp": {"enabled": True, "url": fake.serve(frp), "user": "demo", "password": "mot-de-passe-de-demonstration"},
                     "portainer": {"enabled": True, "url": fake.serve(portainer), "key": "jeton-de-demonstration"},
                     "kuma": {"enabled": True, "url": fake.serve(kuma), "key": "cle-de-demonstration", "page": "maison"},
                     # aucun vrai site n'est contacté : toutes les pages d'état sont locales
                     "outages": {"enabled": True, "apps": {"cloudflare": {"show": "always"}, "claude": {"show": "always"}}, "pages": {"hebergeur": {"name": "Mon hébergeur", "url": "https://status.example.org"}}}})
