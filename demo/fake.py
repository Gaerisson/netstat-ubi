"""Réseau entièrement inventé : une passerelle UniFi à deux accès Internet, un AdGuard Home et un journal de pare-feu.

Aucune adresse ici n'existe sur Internet : elles viennent des plages réservées à la documentation (RFC 5737).
Quelques noms de domaine connus servent à montrer la reconnaissance des applications ; rien ne leur est demandé."""
import inspect
import json, math, random, re, socket, struct, threading, time, zlib
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .gateway import Gateway

R = random.Random(7)
SOCKET = {"NAS": 5, "Télé salon": 5, "Onduleur": 5, "Portier vidéo": 11, "Console": 4, "Serveur maison": 6, "Borne de recharge": 6}     # port 5 : le switch d'une autre marque
LINK = {16: (1, 2, 3, 5, 16), 8: (1,)}     # ports reliés à un autre équipement
MAC = "02:00:00:00:{:02x}:{:02x}".format
GW, AP1, AP2, SW1, SW2 = (MAC(0, i) for i in range(1, 6))
#        nom, fabricant, réseau, filaire, débit moyen (Mbit/s), poids dans le journal
DEVICES = [
    ("Poste atelier", "Intel", "Maison", 1, 42, 9), ("NAS", "Synology", "Maison", 1, 18, 5), ("Portable Lina", "Apple", "Maison", 0, 12, 8),
    ("Téléphone Sacha", "Samsung", "Maison", 0, 4, 7), ("Tablette salon", "Apple", "Maison", 0, 7, 4), ("Télé salon", "LG Electronics", "Maison", 1, 24, 6),
    ("Console", "Sony", "Maison", 1, 31, 3), ("Imprimante", "Brother", "Maison", 0, 0, 1), ("Serveur maison", "ASRock", "Maison", 1, 9, 6),
    ("Portier vidéo", "Ubiquiti", "Objets", 1, 6, 3), ("Borne de recharge", "Schneider", "Objets", 1, 1, 2), ("Onduleur", "Eaton", "Objets", 1, 1, 2),
    ("Thermostat", "Espressif", "Objets", 0, 0, 1), ("Prise bureau", "Tuya", "Objets", 0, 0, 2), ("Ampoule entrée", "Signify", "Objets", 0, 0, 1),
    ("Aspirateur", "Roborock", "Objets", 0, 0, 1), ("Enceinte cuisine", "Sonos", "Maison", 0, 1, 2), ("Invité 1", "Google", "Invités", 0, 2, 2),
    ("Portable travail", "Dell", "Maison", 0, 15, 6), ("Montre", "Garmin", "Maison", 0, 0, 1)]
LOCAL = {f"192.0.2.{10 + i}" for i, d in enumerate(DEVICES) if d[1] in ("Brother", "Tuya", "Signify")}     # réservés au réseau local
SITES = ["www.youtube.com", "r3.googlevideo.com", "www.netflix.com", "api.spotify.com", "gateway.discord.gg", "web.whatsapp.com", "zoom.us", "www.instagram.com", "www.reddit.com",
         "cdn.steamstatic.com", "www.playstation.com", "mail.google.com", "outlook.office365.com", "github.com", "www.twitch.tv", "teams.microsoft.com", "www.tiktok.com",
         "api.meteo.example", "forum.example", "docs.example", "boutique.example", "actus.example", "sauvegarde.example"]
ADS = ["pub.regie.example", "suivi.mesure.example", "telemetrie.objets.example", "ads.reseau.example", "pixel.social.example"]
ADDR = {s: f"203.0.113.{10 + 8 * i}" for i, s in enumerate(SITES)}
SCAN = [f"198.51.100.{i}" for i in range(3, 240, 7)]
# découpage inventé, au format de la base de pays DB-IP
GEO = "\n".join(f"{net}.{i * 32},{net}.{i * 32 + 31},{cc}" for net, l in
                (("198.51.100", "CN RU US BR IN VN NL TR".split()), ("203.0.113", "FR US DE NL IE US FR GB".split())) for i, cc in enumerate(l)) + "\n"


def wave(i, t, speed=1.0):
    """Variation douce et répétable entre 0 et 1, avec un creux la nuit."""
    h = time.localtime(t).tm_hour + time.localtime(t).tm_min / 60
    day = .35 + .65 * max(0, math.sin((h - 5) / 24 * 2 * math.pi) * .6 + .4)
    x = t * speed / 60
    return max(.02, day * (.5 + .28 * math.sin(x / 3.1 + i) + .22 * math.sin(x * 1.7 + i * 2.3)))


def probes(t, base, avail):
    return [{"target": x, "type": k, "availability": avail, "latency_average": round(base + j + 2 * wave(20 + j, t, 9), 1)}
            for j, (x, k) in enumerate((("ping.example.net", "icmp"), ("dns.example.org", "dns"), ("www.example.com", "icmp")))]


PORTIER = MAC(1, next(i for i, d in enumerate(DEVICES) if "Portier" in d[0]))


class Net:
    """État du faux réseau à un instant donné, au format brut de l'API locale UniFi."""
    def __init__(self):
        self.t0, self.cut, self.acc, self.off = time.time(), False, {}, {}
        fix = lambda ip: {"use_fixedip": True, "fixed_ip": ip}
        rule = lambda name, port, to, to_port, proto="tcp", src="any", on=True, log=True: {"name": name, "enabled": on, "pfwd_interface": "wan", "src": src, "dst_port": port, "fwd": to, "fwd_port": to_port, "proto": proto, "log": log}
        self.gw = Gateway(users=[{"mac": MAC(1, i), "name": d[0], **({"note": "Dans la baie, étagère du haut"} if i == 0 else {}), **(fix(f"192.0.2.{10 + i}") if i % 3 == 0 else {})} for i, d in enumerate(DEVICES)] +
                                [{"mac": MAC(2, i), "name": n, **fix(f"192.0.2.{141 + i}")} for i, n in enumerate(("Arrosage", "Station météo"))],
                          rules=[{**rule("Sauvegarde d'un ami", "2022", "192.0.2.18", "22"), "src_limiting_enabled": True, "src_limiting_type": "firewall_group", "src_firewall_group_id": "g1"}, rule("Site web maison", "443", "192.0.2.18", "443"), rule("Serveur de jeu", "27100-27110", "192.0.2.10", "27100-27110", "tcp_udp", on=False),
                                 rule("Sauvegarde distante", "2222", "192.0.2.18", "22", src="198.51.100.24", log=False)])
        self.gw.policies.append({"id": "demo-cam", "name": "Caméras sans Internet", "enabled": True, "loggingEnabled": False, "action": {"type": "BLOCK"}, "source": {"zoneId": "z-iot"}, "destination": {"zoneId": "z-out"},
                                 "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "index": 1, "metadata": {"origin": "USER_DEFINED"}})
        self.gw.order["z-iot", "z-out"] = ["demo-cam"]
        self.gw.devices = list(self.devices(self.t0))
        self.gw.rest["networkconf"].append({"_id": "v1", "name": "Tunnel Pays-Bas", "purpose": "vpn-client", "enabled": True})

    def handle(self, method, path, body):
        """Passerelle qui s'écrit : les états viennent du réseau simulé, les réglages de `Gateway`."""
        if method == "GET" and "/stat/" in path:
            return 200, self.reply(path)
        if body and body.get("action") == "POWER_CYCLE":        # .../devices/dev-<mac>/interfaces/ports/<n>/actions
            p = path.split("/")
            self.off[p[-5][4:], int(p[-2])] = time.time() + 5
        return self.gw.handle(method, path, body)

    def clients(self, t):
        for i, (name, oui, net, wired, rate, _) in enumerate(DEVICES):
            u = self.gw.user(MAC(1, i)) if hasattr(self, "gw") else {}
            if u.get("blocked"):
                continue
            real, name = name, u.get("name") or name
            down = rate * wave(i, t, 3) * 125000
            c = {"mac": MAC(1, i), "ip": f"192.0.2.{10 + i}", "name": name, "oui": oui, "network": net, "is_wired": bool(wired), "is_guest": net == "Invités",
                 "uptime": int(t - self.t0) + 86400 * (1 + i % 9), "satisfaction": 99 - i % 7, "note": u.get("note"), "dev_id": 900 + i if i % 2 == 0 else None, "use_fixedip": bool(u.get("use_fixedip")), "fixed_ip": u.get("fixed_ip")} | ({"vlan": 20} if net == "Objets" else {})
            if wired:
                c |= {"wired-tx_bytes-r": down, "wired-rx_bytes-r": down * (4 if "Portier" in real else .09),
                      "last_uplink_name": "Switch baie" if i % 2 else "Switch bureau", "sw_port": SOCKET.get(real, 2 + i % 7), "wired_rate_mbps": 2500 if i == 0 else 1000}
            else:
                far = i % 4 * 9
                c |= {"tx_bytes-r": down, "rx_bytes-r": down * .1, "essid": {"Objets": "Atelier-IoT", "Invités": "Atelier-Invités"}.get(net, "Atelier"),
                      "ap_mac": AP1 if i % 2 else AP2, "radio": "ng" if net == "Objets" else "6e" if i == 2 else "na", "channel": 6 if net == "Objets" else 37 if i == 2 else 44,
                      "signal": int(-46 - far - 3 * wave(i, t, 9)), "tx_rate": 1200000 - far * 30000, "wifi_tx_retries_percentage": 1 + far / 5}
            n = self.count(MAC(1, i), t, down, down * (4 if "Portier" in real else .09), 9e11 / (1 + i), 8e10 / (1 + i))
            yield c | {("wired-" if wired else "") + k: v for k, v in (("tx_bytes", n["rx_bytes"]), ("rx_bytes", n["tx_bytes"]))}

    def count(self, i, t, down, up, a0=0, b0=0):
        """Compteurs d'octets qui montent au rythme du débit affiché, comme ceux d'une vraie passerelle."""
        a = self.acc.setdefault(i, [t, a0 or 4.1e12 / (1 + 4 * i), b0 or 6e11 / (1 + 4 * i)])
        dt, a[0] = max(0, t - a[0]), t
        a[1] += down * dt * (.7 + .6 * R.random())
        a[2] += up * dt * (.7 + .6 * R.random())
        return {"rx_bytes": int(a[1]), "tx_bytes": int(a[2])}

    def devices(self, t):
        total = sum(c.get("wired-tx_bytes-r", c.get("tx_bytes-r", 0)) for c in self.clients(t))
        base = lambda mac, name, model, kind, cpu, mem: {"mac": mac, "name": name, "model": model, "type": kind, "version": "8.4.6", "state": 1, "upgradable": name == "Borne étage",
                                                         "uptime": int(t - self.t0) + 1900000, "system-stats": {"cpu": f"{cpu:.1f}", "mem": f"{mem:.1f}"}}
        one = not self.cut
        wan = lambda n, i, ip, up, act, share, speed, lat: {"ifname": n, "up": up, "is_uplink": act, "ip": ip, "speed": speed, "media": "SFP+" if speed > 2500 else "2.5GBASE-T", "latency": lat,
                                                           "rx_bytes-r": total * share, "tx_bytes-r": total * share * .16 + 2e5, **self.count(i, t, total * share, total * share * .16 + 2e5), "rx_errors": i, "rx_dropped": 12 * i}
        s1, s2 = (.82, .18) if one else (0, 1)
        yield {**base(GW, "Passerelle", "UCG Fiber", "udm", 24 + 18 * wave(3, t, 6), 61 + 3 * wave(5, t)), "temperatures": [{"type": "cpu", "name": "CPU", "value": 52 + 7 * wave(4, t, 2)}, {"type": "board", "name": "Carte", "value": 41 + 3 * wave(6, t)}],
               "storage": [{"name": "Stockage interne", "mount_point": "/data", "size": 30_000_000_000, "used": 9_400_000_000}],
               "sys_stats": {"loadavg_1": "1.42", "loadavg_5": "1.18", "loadavg_15": "0.97", "mem_total": 3_100_000_000},
               "wan1": wan("eth8", 0, "203.0.113.200", one, one, s1, 10000, round(4 + 3 * wave(7, t, 12), 1)),
               "wan2": wan("eth9", 1, "203.0.113.201", True, not one, s2, 2500, round(24 + 14 * wave(8, t, 12), 1)),
               "active_geo_info": {"WAN": {"isp_name": "Fibre Exemple", "isp_organization": "Fibre Exemple SAS", "asn": 64500, "city": "Lyon", "country_name": "France"}, "WAN2": {"isp_name": "Secours 5G", "isp_organization": "Mobile Exemple", "asn": 64501, "city": "Paris", "country_name": "France"}},
               "uptime_stats": {"WAN": {"availability": 99.98, "downtime": 0, "monitors": probes(t, 4, 99.98)}, "WAN2": {"availability": 98.7, "downtime": 1140, "monitors": probes(t, 26, 98.7)}},
               "speedtest-status": {"xput_download": 7420, "xput_upload": 4980, "latency": 4, "rundate": int(self.t0) - 7200, "interface_name": "eth8"},
               "port_table": [{"port_idx": i, "name": f"Port {i}" if i < 5 else "SFP+ 1" if i == 5 else "SFP+ 2", "up": i in (5, 6), "speed": 10000 if i in (5, 6) else 0, "poe_power": "0",
                               "tx_bytes-r": total * .9 if i == 5 else total * .06 if i == 6 else 0, "rx_bytes-r": total * .06 if i == 5 else total * .9 if i == 6 else 0} for i in range(1, 7)]}
        cl = list(self.clients(t))
        for mac, name, model in ((AP1, "Borne salon", "U7 Pro"), (AP2, "Borne étage", "U6 Lite")):
            mine = [c for c in cl if c.get("ap_mac") == mac]
            radios = [("ng", 6, 20, 14), ("na", 44, 80, 21)] + ([("6e", 37, 160, 18)] if mac == AP1 else [])
            yield {**base(mac, name, model, "uap", 6 + 9 * wave(9, t, 5), 47), "num_sta": len(mine), "ip": "192.0.2.%d" % (3 if mac == AP1 else 4), "satisfaction": 97 if mac == AP1 else 78, "guest-num_sta": 1 if mac == AP1 else 0,
                   "rx_bytes": 2.1e11, "tx_bytes": 1.9e12, "tx_bytes-r": sum(c.get("tx_bytes-r", 0) for c in mine), "rx_bytes-r": sum(c.get("rx_bytes-r", 0) for c in mine),
                   "uplink": {"type": "wire", "uplink_device_name": "Switch baie", "uplink_remote_port": 2 if mac == AP1 else 3, "speed": 2500 if mac == AP1 else 1000},
                   "vap_table": [{"essid": n, "radio": r, "channel": ch, "up": True, "num_sta": sum(c["radio"] == r for c in mine) if n == "Atelier" else 0, "satisfaction": 95, "avg_client_signal": -58}
                                 for n in ("Atelier", "Atelier-Invités") for r, ch, _, _ in radios if n == "Atelier" or r == "ng"],
                   "radio_table": [{"radio": r, "ht": bw} for r, _, bw, _ in radios],
                   "radio_table_stats": [{"radio": r, "channel": ch, "tx_power": pw, "cu_total": int((62 if r == "ng" else 24) * (.6 + .5 * wave(k, t, 8))), "cu_interf": 22 if r == "ng" else 3,
                                          "satisfaction": 91 if r == "ng" else 98, "num_sta": sum(c["radio"] == r for c in mine), "tx_retries_pct": 9.4 if r == "ng" else 2.1}
                                         for k, (r, ch, _, pw) in enumerate(radios)]}
        for mac, name, model, n in ((SW1, "Switch baie", "USW Pro Max 16", 16), (SW2, "Switch bureau", "USW Flex 2.5G", 8)):
            wired = {c["sw_port"]: c for c in cl if c.get("last_uplink_name") == name}
            ports = []
            for i in range(1, n + 1):
                c = wired.get(i)
                cut = self.off.get((mac, i), 0) > t
                ports.append({"port_idx": i, "port_poe": mac == SW1 and i <= 8, "name": c["name"] if c else "Liaison" if i in LINK[n] else f"Port {i}", "up": not cut and (bool(c) or i in LINK[n]), "speed": 10000 if i in LINK[n] else c["wired_rate_mbps"] if c else 0,
                              "poe_power": "0" if cut else "4.8" if c and c["mac"] == PORTIER else "7.2" if mac == SW1 and i in (2, 3) else "0", "tx_bytes-r": c["wired-tx_bytes-r"] if c else total * .4 if i == 1 else 0,
                              "rx_bytes-r": c["wired-rx_bytes-r"] if c else total * .06 if i == 1 else 0, "rx_errors": 3 if i == 5 and c else 0})
            yield {**base(mac, name, model, "usw", 8, 38), "ip": "192.0.2.%d" % (5 if mac == SW1 else 6), "port_table": ports,
                   "uplink": {"type": "wire", "uplink_device_name": "Passerelle" if mac == SW1 else "Switch baie", "uplink_mac": GW if mac == SW1 else SW1,
                              "uplink_remote_port": 5 if mac == SW1 else 16, "speed": 10000}}

    def reply(self, path):
        t = time.time()
        kind = path.rsplit("/", 1)[-1]
        data = [next(self.devices(t))] if "/device/" in path else list(self.devices(t)) if kind == "device" else list(self.clients(t)) if kind == "sta" else [
            {"bssid": "02:00:00:00:0a:%02x" % i, "radio": r, "channel": ch, "signal": sig, "age": 40} for i, (r, ch, sig) in enumerate(NEAR)] if kind == "rogueap" else [
            {"subsystem": "vpn", "remote_user_num_active": 1}, {"subsystem": "wan", "status": "ok"}]
        return {"meta": {"rc": "ok"}, "data": data}


# réseaux voisins : (radio, canal, signal)
NEAR = [("ng", 1, -61), ("ng", 1, -72), ("ng", 1, -80), ("ng", 6, -66), ("ng", 6, -83), ("ng", 11, -58), ("ng", 11, -70), ("ng", 11, -74), ("ng", 11, -88), ("ng", 3, -85),
        ("na", 36, -71), ("na", 36, -82), ("na", 52, -77), ("na", 100, -69), ("na", 100, -84), ("na", 116, -86), ("6e", 5, -83)]


def pick():
    i = R.choices(range(len(DEVICES)), [d[5] for d in DEVICES])[0]
    return f"192.0.2.{10 + i}", DEVICES[i]


def connection(cut=False):
    """Une connexion au hasard : (sens, bloquée, source, destination, port, protocole, règle, accès, domaine)."""
    wan = 1 if cut or R.random() < .18 else 0
    x = R.random()
    if x < .13:
        return "in", 1, R.choice(SCAN), "203.0.113.20%d" % wan, R.choice([22, 23, 80, 443, 445, 3389, 5060, 8080, 8443]), "TCP", "Internet - Tout bloquer", wan, ""
    if x < .16:
        return "in", 0, R.choice(SCAN[:6]), "192.0.2.18", 443, "TCP", "Site web maison", wan, ""
    ip, d = pick()
    if ip in LOCAL:
        return "out", 1, ip, R.choice(list(ADDR.values())), R.choice([443, 8883]), "TCP", "Appareils locaux - Pas d'Internet", wan, ""
    if x < .22:
        return "out", 1, ip, R.choice(SCAN), R.choice([25, 6881, 1900]), R.choice(["TCP", "UDP"]), "Ports interdits", wan, ""
    s = R.choice(SITES)
    return "out", 0, ip, ADDR[s], R.choice([443, 443, 443, 443, 80, 993, 3478]), R.choice(["TCP", "TCP", "UDP"]), "Sortie autorisée", wan, s


def syslog(c):
    s, b, src, dst, p, pr, rule, wan, _ = c
    a, z = ("br0", f"eth{8 + wan}") if s == "out" else (f"eth{8 + wan}", "br0")
    chain = "LAN_WAN" if s == "out" else "WAN_LAN"
    return (time.strftime("<4>%b %d %H:%M:%S ", time.localtime()) + f'Passerelle [{chain}-{"D" if b else "A"}-10001] DESCR="{rule}" IN={a} OUT={z} MAC=x SRC={src} DST={dst} '
            f"LEN=60 TTL=63 PROTO={pr} SPT={R.randint(20000, 60000)} DPT={p} SYN URGP=0").encode()


class Dns:
    """Journal d'AdGuard Home, 100 lignes par page, la plus récente en tête."""
    def __init__(self):
        self.log, self.lock = deque(maxlen=2000), threading.Lock()

    UP = (("https://dns.quad9.net:443/dns-query", 14, 46), ("tls://one.one.one.one:853", 9, 28))

    def add(self, client, name, ip, blocked):
        cached = not blocked and R.random() < .68
        up, a, b = R.choice(self.UP)
        ms = R.uniform(.03, .4) if blocked or cached else R.uniform(120, 420) if R.random() < .02 else R.uniform(a, b)
        now = datetime.now(timezone.utc)
        with self.lock:
            self.log.appendleft({"time": now.strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z", "client": client, "elapsedMs": f"{ms:.4f}", "cached": cached, "upstream": "" if blocked else up, "reason": "FilteredBlackList" if blocked else "NotFilteredNotFound",
                                 "question": {"name": name, "type": "A", "class": "IN"}, "answer": [{"type": "A", "value": ip, "ttl": 60}], "rules": [{"text": f"||{name}^"}] if blocked else []})

    def reply(self, url):
        u = urlsplit(url)
        if u.path.endswith("/status"):
            return {"version": "v0.0-demo", "running": True, "protection_enabled": True}
        if u.path.endswith("/stats"):
            return {"avg_processing_time": .0098, "time_units": "hours", "dns_queries": [0] * 24}
        if u.path.endswith("/dns_info"):
            return {"cache_enabled": True, "cache_size": 4194304, "cache_optimistic": False, "upstream_mode": "load_balance"}
        old = parse_qs(u.query).get("older_than", ["~"])[0]
        with self.lock:
            l = [x for x in self.log if x["time"] < old][:100]
        return {"data": l, "oldest": l[-1]["time"] if l else ""}


def serve(reply):
    """`reply(chemin)` pour une source en lecture, `reply(méthode, chemin, corps)` → (statut, réponse) pour une passerelle qui s'écrit."""
    full = len(inspect.signature(reply).parameters) == 3

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            status, r = 200, None
            if full:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                status, r = reply(self.command, self.path, json.loads(raw) if raw else None)
            else:
                r = reply(self.path)
            d = r.encode() if isinstance(r, str) else json.dumps(r).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8" if isinstance(r, str) else "application/json")
            self.send_header("Content-Length", str(len(d)))
            self.end_headers()
            self.wfile.write(d)

        do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

        def log_message(self, *a):
            pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{s.server_port}"


def telegram(method, path, body):
    """Faux Telegram : accepte n'importe quel jeton, écrit les messages dans le journal de la démonstration."""
    if path.endswith("/getUpdates"):
        return 200, {"ok": True, "result": [{"update_id": 1, "message": {"chat": {"id": -1002, "title": "Famille"}}}, {"update_id": 2, "message": {"chat": {"id": 42, "first_name": "Camille"}}}]}
    if str(body.get("chat_id")) not in ("42", "-1002"):
        return 400, {"ok": False, "description": "Bad Request: chat not found"}
    print("Telegram →", json.dumps(body, ensure_ascii=False), flush=True)
    return 200, {"ok": True, "result": {}}


def traffic(net, dns, port, stop, rate=5):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    while not stop.wait(R.expovariate(rate)):
        c = connection(net.cut)
        if c[8]:
            dns.add(c[2], c[8], c[3], False)
        if R.random() < .12:
            dns.add(pick()[0], R.choice(ADS), "0.0.0.0", True)
        sock.sendto(syslog(c), ("127.0.0.1", port))


def picture(path):
    """Image PNG inventée (une pastille dont la teinte dépend du numéro), à la place de celles d'Ubiquiti."""
    n, w = int(re.search(r"/(\d+)_", path)[1]), 60
    rgb = bytes(int(70 + 150 * (.5 + .5 * math.sin(n * 1.7 + k * 2.1))) for k in range(3))
    rows = b"".join(b"\0" + b"".join(rgb + (b"\xff" if (x - 29.5) ** 2 + (y - 29.5) ** 2 < 620 else b"\0") for x in range(w)) for y in range(w))
    part = lambda k, d: struct.pack("!I", len(d)) + k + d + struct.pack("!I", zlib.crc32(k + d))
    return b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack("!2I5B", w, w, 8, 6, 0, 0, 0)) + part(b"IDAT", zlib.compress(rows)) + part(b"IEND", b"")
