"""Lecture directe de la passerelle UniFi (API locale, clé en lecture). Aucun appel ne modifie quoi que ce soit."""
from .net import Client, HttpError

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

    def _get(self, what):
        r = self.fetch(f"/api/s/{self.site}/stat/{what}")
        meta = _d(_d(r).get("meta"))
        if meta.get("rc") != "ok":
            raise HttpError(401 if "Login" in str(meta.get("msg")) or "Permission" in str(meta.get("msg")) else 400)
        return _l(r.get("data"))

    def poll(self):
        devs, stas, health = self._get("device"), self._get("sta"), self._get("health")
        gw = next((d for d in devs if d.get("type") in GATEWAYS), {})
        wans = self._wans(gw)
        self.ifaces = {i: w["id"] for w in wans for i in w["ifaces"]}
        aps = [self._ap(d) for d in devs if d.get("type") == "uap"]
        names = {d.get("mac"): _s(d.get("name") or d.get("model")) for d in devs}
        wifi = {}
        clients = [self._client(c, names) for c in stas if c.get("mac")]
        for c in clients:
            if c["ssid"]:
                wifi[c["ssid"]] = wifi.get(c["ssid"], 0) + 1
        self.net = {"gateway": self._gateway(gw), "wans": wans, "aps": aps, "switches": [self._switch(d) for d in devs if d.get("type") == "usw"],
                    "clients": clients, "wifi": wifi,
                    "vpn": next((whole(h.get("remote_user_num_active")) for h in health if h.get("subsystem") == "vpn"), None),
                    "health": {_s(h.get("subsystem")): _s(h.get("status")) for h in health if h.get("subsystem")}}

    @staticmethod
    def _base(d):
        sy = _d(d.get("system-stats"))
        return {"id": _s(d.get("mac")), "name": _s(d.get("name") or d.get("model")), "model": _s(d.get("model")), "ver": _s(d.get("version")),
                "up": d.get("state", 1) == 1, "update": bool(d.get("upgradable")), "uptime": whole(d.get("uptime")), "cpu": num(sy.get("cpu")), "mem": num(sy.get("mem"))}

    def _gateway(self, d):
        if not d:
            return {}
        t = _l(d.get("temperatures"))
        t = [x for x in (num(x.get("value")) for x in ([x for x in t if x.get("type") == "cpu"] or t)) if x is not None]
        return {**self._base(d), "temp": max(t, default=None)}

    def _wans(self, d):
        out, geo, stats, test = [], _d(d.get("active_geo_info")), _d(d.get("uptime_stats")), _d(d.get("speedtest-status"))
        for i in range(1, 9):
            w = d.get(f"wan{i}")
            if not isinstance(w, dict):
                continue
            wid = "WAN" if i == 1 else f"WAN{i}"
            up, st = bool(w.get("up")), _d(stats.get(wid))
            if up:
                self.seen.add(wid)
            ifaces = list(dict.fromkeys(_s(w.get(k), 15) for k in ("ifname", "uplink_ifname", "name") if w.get(k)))
            lat = num(w.get("latency")) or num(st.get("latency_average"))
            out.append({"id": wid, "isp": _s(_d(geo.get(wid)).get("isp_name")), "ifaces": ifaces, "up": up, "active": bool(w.get("is_uplink")),
                        "ever": wid in self.seen, "ip": _s(w.get("ip"), 45), "speed": whole(w.get("speed")), "media": _s(w.get("media"), 20),
                        "down": mbit(w.get("rx_bytes-r")) if up else None, "upl": mbit(w.get("tx_bytes-r")) if up else None, "lat": lat if up else None,
                        "avail": num(w.get("availability") or st.get("availability"), 2), "rx": whole(w.get("rx_bytes")), "tx": whole(w.get("tx_bytes")),
                        "errors": whole(w.get("rx_errors")), "dropped": whole(w.get("rx_dropped")), "test": None})
        if test.get("rundate"):
            w = next((w for w in out if test.get("interface_name") in w["ifaces"]), next((w for w in out if w["active"]), None))
            if w:
                w["test"] = {"down": num(test.get("xput_download")), "up": num(test.get("xput_upload")), "ping": num(test.get("latency")), "t": whole(test["rundate"])}
        return out

    def _ap(self, d):
        width = {r.get("radio"): whole(r.get("ht")) for r in _l(d.get("radio_table"))}
        rad = [{"band": BANDS.get(r.get("radio"), "?"), "ch": whole(r.get("channel")), "bw": whole(r.get("bw")) or width.get(r.get("radio")), "pw": whole(r.get("tx_power")),
                "util": whole(r.get("cu_total")), "interf": whole(r.get("cu_interf")), "sat": whole(r.get("satisfaction")), "n": whole(r.get("num_sta")) or 0,
                "retry": num(r.get("tx_retries_pct"))} for r in _l(d.get("radio_table_stats"))]
        return {**self._base(d), "n": whole(d.get("num_sta")) or 0, "radios": rad, "link": whole(_d(d.get("uplink")).get("speed"))}

    def _switch(self, d):
        return {**self._base(d), "ports": [{"i": whole(p.get("port_idx")), "name": _s(p.get("name"), 40), "up": bool(p.get("up")), "speed": whole(p.get("speed")),
                                            "poe": num(p.get("poe_power")), "down": mbit(p.get("tx_bytes-r")), "upl": mbit(p.get("rx_bytes-r")),
                                            "errors": (whole(p.get("rx_errors")) or 0) + (whole(p.get("tx_errors")) or 0)} for p in _l(d.get("port_table"))]}

    @staticmethod
    def _client(c, names):
        wired = bool(c.get("is_wired"))
        pre = "wired-" if wired else ""
        g = lambda k: c.get(pre + k, c.get(k))
        return {"id": _s(c.get("mac")), "ip": _s(c.get("ip") or c.get("last_ip") or c.get("fixed_ip"), 45), "name": _s(c.get("name") or c.get("hostname")), "oui": _s(c.get("oui"), 40),
                "wired": wired, "guest": bool(c.get("is_guest")), "net": _s(c.get("network"), 40), "ssid": "" if wired else _s(c.get("essid"), 40),
                "ap": "" if wired else names.get(c.get("ap_mac"), ""), "ch": whole(c.get("channel")), "band": "" if wired else BANDS.get(c.get("radio"), ""),
                "sig": None if wired else whole(c.get("signal")), "sat": whole(c.get("satisfaction")), "uptime": whole(c.get("uptime")),
                "link": whole((num(c.get("tx_rate")) or 0) / 1000) or whole(c.get("wired_rate_mbps")), "retry": num(c.get("wifi_tx_retries_percentage")),
                "down": mbit(g("tx_bytes-r")), "upl": mbit(g("rx_bytes-r")), "rx": whole(g("tx_bytes")), "tx": whole(g("rx_bytes")),
                "sw": _s(c.get("last_uplink_name"), 40) if wired else "", "port": whole(c.get("sw_port")) if wired else None,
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
    return {k: v for k, v in m.items() if v is not None}
