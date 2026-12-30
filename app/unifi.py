"""Lecture directe de la passerelle UniFi (API locale, clé en lecture). Aucun appel ne modifie quoi que ce soit."""
import ipaddress, time
from urllib.parse import quote
from .net import Client, HttpError

AIR = 600       # les réseaux voisins changent peu : relus toutes les dix minutes
RETRY = 3600    # une information facultative refusée n'est redemandée qu'une heure plus tard
KNOWN = 600     # les noms et les notes des appareils connus sont relus toutes les dix minutes
STILL = 30      # secondes sans changement des compteurs avant de conclure « aucun trafic » : la passerelle ne les rafraîchit que toutes les 12 s environ
TESTS = 900     # les tests de débit sont rares : leur historique est relu tous les quarts d'heure
GATEWAYS = ("udm", "uxg", "ucg", "ugw", "usg")
BANDS = {"ng": "2.4", "na": "5", "6e": "6", "ad": "60"}


def num(v, digits=1):
    try:
        return round(float(v), digits)
    except (TypeError, ValueError):
        return None


def whole(v):
    n = num(v, 0)
    return None if n is None else int(n)


def mbit(v):
    n = num(v, 0)
    return None if n is None else round(max(n, 0) * 8 / 1e6, 3)


def score(v):
    """Note de 0 à 100 ; UniFi met -1 quand il n'y a personne à noter."""
    n = whole(v)
    return n if n is not None and n >= 0 else None


def _d(v):
    return v if isinstance(v, dict) else {}


def _l(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _s(v, n=80):
    return str(v)[:n] if v not in (None, "") else ""


class Unifi:
    def __init__(self, url, key, site="default", fetch=None, pin="", on_pin=None):
        self.fetch = fetch or Client(url.rstrip("/") + "/proxy/network", {"X-API-KEY": key, "Accept": "application/json"}, pin=pin, on_pin=on_pin)
        self.site, self.net, self.ifaces, self.seen = site, None, {}, {"WAN"}
        # liaison à part pour la lecture rapide des ISP : elle n'attend jamais le grand relevé
        self.quick = fetch or Client(url.rstrip("/") + "/proxy/network", {"X-API-KEY": key, "Accept": "application/json"}, timeout=4, pin=pin)
        self.gw, self.base = "", {}
        # et une pour les gros tableaux facultatifs (noms des modèles, volumes par application)
        self.aside = fetch or Client(url.rstrip("/") + "/proxy/network", {"X-API-KEY": key, "Accept": "application/json"}, pin=pin)
        self.prints, self.prints_t, self.labels = None, -RETRY, {}
        self.users, self.users_t = {}, -KNOWN
        self.near, self.near_t = None, 0
        self.runs, self.runs_t = [], 0

    def stale(self):
        """À appeler quand un nom ou une note vient d'être écrit : la table est relue au prochain relevé."""
        self.users_t = -KNOWN

    def people(self):
        """Noms et notes posés dans UniFi. Le relevé des appareils connectés ne les donne pas toujours."""
        if time.monotonic() - self.users_t < KNOWN:
            return
        self.users_t = time.monotonic()
        try:
            self.users = {_s(u.get("mac")).lower(): (_s(u.get("name")), _s(u.get("note"), 500)) for u in self.rest("user") if u.get("mac") and (u.get("name") or u.get("note"))}
        except Exception:       # facultatif : le relevé continue sans
            pass

    def _more(self, c):
        name, note = self.users.get(_s(c.get("mac")).lower(), ("", ""))
        dev = whole(c.get("dev_id_override")) or whole(c.get("dev_id"))
        return {"name": _s(c.get("name")) or name or _s(c.get("hostname")), "note": _s(c.get("note"), 500) or note, "dev": dev if dev and dev > 0 else None, "picked": bool(whole(c.get("dev_id_override")))}

    def rest(self, what):
        """Table de configuration (réseaux, appareils connus, ouvertures), sur la liaison à part."""
        return self._get(what, self.aside, "rest")

    def honeypots(self):
        """Adresses pièges de la passerelle, à ne jamais solliciter. ValueError si la réponse n'est pas celle attendue."""
        c = next((x for x in self._get("setting", self.aside, "get") if _d(x).get("key") == "ips"), None)       # le reste, dont des secrets, est oublié ici
        if not c or not isinstance(c.get("honeypot_enabled"), bool) or not isinstance(c.get("honeypot") or [], list):
            raise ValueError("honeypot")
        return list(dict.fromkeys(str(ipaddress.ip_address(_d(x).get("ip_address"))) for x in c.get("honeypot") or [])) if c["honeypot_enabled"] else []

    def _get(self, what, fetch=None, kind="stat"):
        r = (fetch or self.fetch)(f"/api/s/{self.site}/{kind}/{what}")
        meta = _d(_d(r).get("meta"))
        if meta.get("rc") != "ok":
            raise HttpError(401 if "Login" in str(meta.get("msg")) or "Permission" in str(meta.get("msg")) else 400)
        return _l(r.get("data"))

    def poll(self):
        devs, stas, health = self._get("device"), self._get("sta"), self._get("health")
        gw = next((d for d in devs if d.get("type") in GATEWAYS), {})
        wans = self._tested(self._wans(gw))
        self.gw = _s(gw.get("mac"))
        self.ifaces = {i: w["id"] for w in wans for i in w["ifaces"]}
        aps = [self._ap(d) for d in devs if d.get("type") == "uap"]
        names = {d.get("mac"): _s(d.get("name") or d.get("model")) for d in devs}
        wifi = {}
        self.people()
        clients = [{**self._client(c, names), **self._print(c), **self._more(c)} for c in stas if c.get("mac")]
        for c in clients:
            if c["ssid"]:
                wifi[c["ssid"]] = wifi.get(c["ssid"], 0) + 1
        self.net = {"gateway": self._gateway(gw), "wans": wans, "aps": aps, "near": self._near(devs) if aps else None, "switches": [self._switch(d) for d in devs if d.get("type") == "usw"],
                    "clients": clients, "wifi": wifi,
                    "vpn": next((whole(h.get("remote_user_num_active")) for h in health if h.get("subsystem") == "vpn"), None),
                    "health": {_s(h.get("subsystem")): _s(h.get("status")) for h in health if h.get("subsystem")}}

    def _near(self, devs):
        """Réseaux voisins comptés par canal, avec leur signal le plus fort. Aucun nom n'est gardé. None si la passerelle ne les donne pas."""
        if time.monotonic() < self.near_t:
            return self.near
        try:
            own = {_s(v.get("bssid")).lower() for d in devs for v in _l(d.get("vap_table")) if v.get("bssid")}
            seen = {}
            for x in _l(self._get("rogueap", self.aside)):
                mac, band, ch, sig = _s(x.get("bssid")).lower(), BANDS.get(x.get("radio")), whole(x.get("channel")), whole(x.get("signal"))
                if mac and mac not in own and band and ch and (whole(x.get("age")) or 0) <= 86400:
                    seen[mac] = (band, ch, max((s for s in (sig, seen.get(mac, (0, 0, None))[2]) if s is not None), default=None))
            out = {}
            for band, ch, sig in seen.values():
                v = out.setdefault((band, ch), {"band": band, "ch": ch, "n": 0, "sig": None})
                v["n"] += 1
                v["sig"] = max((s for s in (sig, v["sig"]) if s is not None), default=None)
            self.near, self.near_t = [out[k] for k in sorted(out)], time.monotonic() + AIR
        except Exception:           # facultatif : le relevé continue sans
            self.near, self.near_t = None, time.monotonic() + RETRY
        return self.near

    def _print(self, c):
        """Modèle, famille et marque reconnus par UniFi. Vides si la passerelle ne les donne pas."""
        if self.prints is None and time.monotonic() - self.prints_t >= RETRY and any(c.get(k) for k in ("dev_id", "dev_id_override", "dev_cat", "dev_vendor")):
            self.prints_t = time.monotonic()
            try:
                r = self.aside("/v2/api/fingerprint_devices/0")
                self.prints = {"dev_id": {k: _s(_d(v).get("name")) for k, v in r["dev_ids"].items()}, "dev_cat": {k: _s(v) for k, v in r["dev_type_ids"].items()},
                               "dev_vendor": {k: _s(v) for k, v in r["vendor_ids"].items()},
                               "kin": {k: (_d(v).get("dev_type_id"), _d(v).get("vendor_id")) for k, v in r["dev_ids"].items()}}
            except Exception:       # facultatif : le relevé continue sans
                pass
        t = self.prints or {}
        if own := whole(c.get("dev_id_override")):      # modèle choisi à la main : dev_id, dev_cat et dev_vendor décrivent encore la détection automatique
            cat, vendor = t.get("kin", {}).get(str(own), (None, None))
            c = {"dev_id": own, "dev_cat": cat, "dev_vendor": vendor}
        g = lambda k: t.get(k, {}).get(str(c.get(k)), "")
        return {"model": g("dev_id"), "family": g("dev_cat"), "brand": g("dev_vendor")}

    def traffic(self, start, end):
        """Octets par appareil et par application entre deux instants (ms), « » pour le trafic non reconnu ; None si la passerelle ne les donne pas."""
        try:
            use = _l(self.aside(f"/v2/api/site/{self.site}/traffic?start={int(start)}&end={int(end)}&includeUnidentified=true")["client_usage_by_app"])
            if not use:
                return None
            if not self.labels:
                got, off = {}, 0
                while off < 10000:
                    r = self.aside(f"/integration/v1/dpi/applications?offset={off}&limit=200")
                    l = _l(r["data"])
                    got.update({whole(x.get("id")): _s(x.get("name")) for x in l})
                    off += len(l)
                    if not l or off >= (whole(r.get("totalCount")) or 0):
                        break
                self.labels = got
            out = {}
            for u in use:
                mac = _s(_d(u.get("client")).get("mac")).lower()
                for x in _l(u.get("usage_by_app")):
                    a, n = whole(x.get("application")), whole(x.get("total_bytes"))
                    if mac and a is not None and n and n > 0:
                        # UniFi numérote une application à l'intérieur de sa catégorie
                        name = self.labels.get(a if a > 65535 else ((whole(x.get("category")) or 0) << 16) + a, "")
                        d = out.setdefault(mac, {})
                        d[name] = d.get(name, 0) + n
            return out or None
        except Exception:           # interface non documentée : absente ou différente selon la version
            return None

    def fast(self, now=None):
        """Lecture rapide des ISP seuls : débit tiré des compteurs d'octets entre deux lectures."""
        if not self.gw:
            return []
        if self.quick is not self.fetch:
            self.quick.pin = getattr(self.fetch, "pin", "")     # même certificat que le grand relevé, jamais un autre
        gw = next(iter(self._get("device/" + quote(self.gw, safe=":"), self.quick)), {})
        now, out = time.monotonic() if now is None else now, []
        for w in self._wans(gw):
            down, upl, old = w["down"], w["upl"], self.base.get(w["id"])
            if old and now - old[5] > 60:       # personne ne regardait : une moyenne aussi longue ne dirait rien
                old = None
            if not w["up"] or w["rx"] is None or w["tx"] is None:
                self.base.pop(w["id"], None)
            else:
                t, rx, tx, d0, u0, _ = old or (now, w["rx"], w["tx"], down, upl, now)
                dt, drx, dtx = now - t, w["rx"] - rx, w["tx"] - tx
                if old and (drx < 0 or dtx < 0 or dt <= 0):     # compteur remis à zéro : on repart d'ici
                    down, upl = d0, u0
                elif old and not drx and not dtx:       # pas encore rafraîchi par la passerelle, ou plus aucun trafic : l'heure du dernier changement reste
                    if dt >= STILL:
                        d0 = u0 = 0.
                    self.base[w["id"]] = (t, rx, tx, d0, u0, now)
                    out.append(self._quick(w, d0, u0))
                    continue
                elif old:
                    dt = min(dt, STILL)                 # après un long repos, le volume ne date que du dernier rafraîchissement
                    down, upl = round(drx * 8e-6 / dt, 2), round(dtx * 8e-6 / dt, 2)
                self.base[w["id"]] = (now, w["rx"], w["tx"], down, upl, now)
            out.append(self._quick(w, down, upl))
        return out

    @staticmethod
    def _quick(w, down, upl):
        return {"id": w["id"], "up": w["up"], "active": w["active"], "down": down, "upl": upl, "lat": w["lat"], "avail": w["avail"], "rx": w["rx"], "tx": w["tx"]}

    @staticmethod
    def _base(d):
        sy = _d(d.get("system-stats"))
        return {"id": _s(d.get("mac")), "name": _s(d.get("name") or d.get("model")), "model": _s(d.get("model")), "ver": _s(d.get("version")),
                "up": d.get("state", 1) == 1, "update": bool(d.get("upgradable")), "uptime": whole(d.get("uptime")), "cpu": num(sy.get("cpu")), "mem": num(sy.get("mem"))}

    def _gateway(self, d):
        if not d:
            return {}
        l = t = _l(d.get("temperatures"))
        t = [x for x in (num(x.get("value")) for x in ([x for x in t if x.get("type") == "cpu"] or t)) if x is not None]
        sy = _d(d.get("sys_stats"))
        load = [num(sy.get(f"loadavg_{i}"), 2) for i in (1, 5, 15)]
        return {**self._base(d), "ports": self._ports(d), "temp": max(t, default=None),
                "temps": [{"name": _s(x.get("name"), 30), "v": num(x.get("value"))} for x in l[:8] if num(x.get("value")) is not None],
                "disks": [{"name": _s(x.get("name") or x.get("mount_point"), 30), "size": whole(x["size"]), "used": whole(x.get("used")) or 0} for x in _l(d.get("storage"))[:8] if whole(x.get("size"))],
                "load": load if None not in load else None, "ram": whole(sy.get("mem_total"))}

    def _wans(self, d):
        out, geo, stats, test = [], _d(d.get("active_geo_info")), _d(d.get("uptime_stats")), _d(d.get("speedtest-status"))
        for i in range(1, 9):
            w = d.get(f"wan{i}")
            if not isinstance(w, dict):
                continue
            wid = "WAN" if i == 1 else f"WAN{i}"
            up, st, at = bool(w.get("up")), _d(stats.get(wid)), _d(geo.get(wid))
            if up:
                self.seen.add(wid)
            ifaces = list(dict.fromkeys(_s(w.get(k), 15) for k in ("ifname", "uplink_ifname", "name") if w.get(k)))
            lat = num(w.get("latency")) or num(st.get("latency_average"))
            out.append({"id": wid, "isp": _s(at.get("isp_name") or at.get("isp_organization")), "org": _s(at.get("isp_organization")), "asn": whole(at.get("asn")) or None,
                        "city": _s(at.get("city"), 40), "country": _s(at.get("country_code") or at.get("country_name"), 40), "ifaces": ifaces, "up": up, "active": bool(w.get("is_uplink")),
                        "ever": wid in self.seen, "ip": _s(w.get("ip"), 45), "speed": whole(w.get("speed")), "media": _s(w.get("media"), 20),
                        "down": mbit(w.get("rx_bytes-r")) if up else None, "upl": mbit(w.get("tx_bytes-r")) if up else None, "lat": lat if up else None,
                        "avail": num(w.get("availability") or st.get("availability"), 2), "rx": whole(w.get("rx_bytes")), "tx": whole(w.get("tx_bytes")),
                        "errors": whole(w.get("rx_errors")), "dropped": whole(w.get("rx_dropped")), "test": None, "downtime": whole(st.get("downtime")),
                        "mon": [{"target": _s(m.get("target"), 60), "type": _s(m.get("type"), 12), "lat": num(m.get("latency_average")), "avail": num(m.get("availability"), 2)}
                                for m in _l(st.get("monitors"))[:8]]})
        if test.get("rundate"):
            w = next((w for w in out if test.get("interface_name") in w["ifaces"]), next((w for w in out if w["active"]), None))
            if w:
                w["test"] = self._test(test.get("xput_download"), test.get("xput_upload"), test.get("latency"), test["rundate"])
        return out

    @staticmethod
    def _test(down, up, ping, t):
        """Un test de débit, ou None s'il n'a rien mesuré (accès débranché, test interrompu)."""
        down, up, t = num(down), num(up), whole(t)
        return {"down": down, "up": up, "ping": num(ping) or None, "t": t // 1000 if t and t > 1e11 else t or None} if (down or 0) > 0 or (up or 0) > 0 else None

    def _tested(self, wans):
        """Complète le dernier test de chaque accès : la fiche de la passerelle n'en garde qu'un, tous accès confondus."""
        if time.monotonic() >= self.runs_t:
            try:
                r = self.aside(f"/v2/api/site/{self.site}/aggregated-dashboard?historySeconds=86400")
                self.runs = [x for k in ("speed_test", "speedtest") for x in _l(_d(r.get(k)).get("data"))]
                self.runs_t = time.monotonic() + TESTS
            except Exception:       # facultatif et non documenté : le relevé continue sans
                self.runs_t = time.monotonic() + RETRY
        for x in self.runs:
            g = _s(x.get("wan_networkgroup")).upper()
            w = next((w for w in wans if w["id"] == ("WAN" if g == "WAN1" else g)), None) if g else next((w for w in wans if x.get("interface_name") in w["ifaces"]), None)
            t = self._test(x.get("download_mbps"), x.get("upload_mbps"), x.get("latency_ms"), x.get("time") or x.get("timestamp"))
            if w and t and (not w["test"] or (t["t"] or 0) > (w["test"]["t"] or 0)):
                w["test"] = t
        return wans

    def _ap(self, d):
        width = {r.get("radio"): whole(r.get("ht")) for r in _l(d.get("radio_table"))}
        rad = [{"band": BANDS.get(r.get("radio"), "?"), "ch": whole(r.get("channel")), "bw": whole(r.get("bw")) or width.get(r.get("radio")), "pw": whole(r.get("tx_power")),
                "util": whole(r.get("cu_total")), "interf": whole(r.get("cu_interf")), "sat": score(r.get("satisfaction")), "n": whole(r.get("num_sta")) or 0,
                "retry": num(r.get("tx_retries_pct"))} for r in _l(d.get("radio_table_stats"))]
        up = _d(d.get("uplink"))
        ssids = [{"name": _s(v.get("essid"), 40), "band": BANDS.get(v.get("radio"), "?"), "ch": whole(v.get("channel")), "n": whole(v.get("num_sta")) or 0,
                  "sat": score(v.get("satisfaction")), "sig": whole(v.get("avg_client_signal"))} for v in _l(d.get("vap_table")) if v.get("essid") and v.get("up", True)]
        return {**self._base(d), "n": whole(d.get("num_sta")) or 0, "radios": rad, "link": whole(up.get("speed")),
                "ip": _s(d.get("ip"), 45), "sat": score(d.get("satisfaction")), "guests": whole(d.get("guest-num_sta")) or 0,
                "rx": whole(d.get("rx_bytes")), "tx": whole(d.get("tx_bytes")), "down": mbit(d.get("tx_bytes-r")), "upl": mbit(d.get("rx_bytes-r")),
                "uplink": self._uplink(d), "ssids": ssids}

    def _switch(self, d):
        return {**self._base(d), "ip": _s(d.get("ip"), 45), "uplink": self._uplink(d), "ports": self._ports(d)}

    @staticmethod
    def _uplink(d):
        up = _d(d.get("uplink"))
        return {"type": _s(up.get("type"), 12), "name": _s(up.get("uplink_device_name"), 40), "mac": _s(up.get("uplink_mac"), 20).lower(),
                "port": whole(up.get("uplink_remote_port")), "signal": whole(up.get("signal")), "speed": whole(up.get("speed"))}

    @staticmethod
    def _ports(d):
        return [{"i": whole(p.get("port_idx")), "name": _s(p.get("name"), 40), "up": bool(p.get("up")), "speed": whole(p.get("speed")),
                 "poe": num(p.get("poe_power")), "down": mbit(p.get("tx_bytes-r")), "upl": mbit(p.get("rx_bytes-r")),
                 "errors": (whole(p.get("rx_errors")) or 0) + (whole(p.get("tx_errors")) or 0)} for p in _l(d.get("port_table"))]

    @staticmethod
    def _client(c, names):
        wired = bool(c.get("is_wired"))
        pre = "wired-" if wired else ""
        g = lambda k: c.get(pre + k, c.get(k))
        return {"id": _s(c.get("mac")), "ip": _s(c.get("ip") or c.get("last_ip") or c.get("fixed_ip"), 45), "name": _s(c.get("name") or c.get("hostname")), "host": _s(c.get("hostname")), "os": _s(c.get("os_name")) if isinstance(c.get("os_name"), str) else "",
                "first": whole(c.get("first_seen")), "seen": whole(c.get("last_seen")), "oui": _s(c.get("oui"), 40),
                "wired": wired, "guest": bool(c.get("is_guest")), "net": _s(c.get("network"), 40), "vlan": whole(c.get("vlan")) or None, "ssid": "" if wired else _s(c.get("essid"), 40),
                "ap": "" if wired else names.get(c.get("ap_mac"), ""), "ch": whole(c.get("channel")), "band": "" if wired else BANDS.get(c.get("radio"), ""),
                "sig": None if wired else whole(c.get("signal")), "sat": score(c.get("satisfaction")), "uptime": whole(c.get("uptime")),
                "link": whole((num(c.get("tx_rate")) or 0) / 1000) or whole(c.get("wired_rate_mbps")), "retry": num(c.get("wifi_tx_retries_percentage")),
                "down": mbit(g("tx_bytes-r")), "upl": mbit(g("rx_bytes-r")), "rx": whole(g("tx_bytes")), "tx": whole(g("rx_bytes")),
                "sw": _s(c.get("last_uplink_name"), 40) if wired else "", "port": whole(c.get("sw_port")) if wired else None,
                "via": _s((c.get("sw_mac") or c.get("last_uplink_mac")) if wired else c.get("ap_mac"), 20).lower(),
                "fixed": bool(c.get("use_fixedip")), "blocked": bool(c.get("blocked"))}

    def wan_of(self, iface):
        return self.ifaces.get(iface, "")

    def measures(self):
        return measures(self.net)


def measures(n):
    """Mesures gardées dans l'historique (une valeur par minute)."""
    g = n["gateway"]
    m = {"cpu": g.get("cpu"), "mem": g.get("mem"), "temp": g.get("temp"), "clients": len(n["clients"]) or None}
    for w in n["wans"]:
        m.update({f"down:{w['id']}": w["down"], f"up:{w['id']}": w["upl"], f"lat:{w['id']}": w["lat"]})
    for a in n["aps"]:
        if a["up"]:
            m["apn:" + a["id"]] = a["n"]
            for r in a["radios"]:
                m.update({f"{k}:{a['id']}:{r['band']}": r[f] for k, f in (("apu", "util"), ("api", "interf"), ("apr", "retry"))})
    return {k: v for k, v in m.items() if v is not None}
