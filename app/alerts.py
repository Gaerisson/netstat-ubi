"""Alertes : règles à seuil, historique, envoi vers ntfy, Discord ou une adresse au choix."""
import json
import queue
import threading
import time

from .net import Client, code

# réglages d'origine : gravité, seuil (None = sans objet), durée avant déclenchement en secondes
RULES = {
    "wan_down": ("bad", None, 15), "wan_switch": ("warn", None, 0), "wan_lat": ("warn", 100, 60), "gw_cpu": ("warn", 90, 60), "gw_temp": ("bad", 85, 60),
    "ap_down": ("warn", None, 60), "new_dev": ("info", None, 0), "lan_out": ("bad", None, 0), "burst": ("warn", 600, 0), "silent": ("warn", 15, 0),
    "source": ("warn", None, 120), "disk": ("bad", None, 0), "mon_down": ("bad", None, 0), "cert_exp": ("warn", 14, 0),
}
TEXT = {
    "fr": {"wan_down": "Connexion Internet coupée : {name}", "wan_switch": "Internet passe maintenant par {name}", "wan_lat": "Latence élevée sur {name} : {value} ms",
           "gw_cpu": "Processeur de la passerelle à {value} %", "gw_temp": "Passerelle à {value} °C", "ap_down": "Équipement hors ligne : {name}",
           "new_dev": "Nouvel appareil sur le réseau : {name} {ip}", "lan_out": "{name} a atteint Internet alors qu'il doit rester en local",
           "burst": "{value} connexions bloquées en une minute", "silent": "Aucun journal du pare-feu depuis {value} min", "source": "Source injoignable : {name}",
           "disk": "Écriture impossible sur le disque", "mon_down": "Service injoignable : {name}", "cert_out": "Certificat expiré : {name}", "cert_exp": "Certificat bientôt expiré : {name}, {value} j",
           "test": "Message d'essai : les alertes arrivent bien", "over": "Terminé : "},
    "en": {"wan_down": "Internet connection down: {name}", "wan_switch": "Internet now goes through {name}", "wan_lat": "High latency on {name}: {value} ms",
           "gw_cpu": "Gateway processor at {value}%", "gw_temp": "Gateway at {value} °C", "ap_down": "Equipment offline: {name}",
           "new_dev": "New device on the network: {name} {ip}", "lan_out": "{name} reached the Internet although it must stay local",
           "burst": "{value} blocked connections within a minute", "silent": "No firewall log for {value} min", "source": "Source unreachable: {name}",
           "disk": "Cannot write to the disk", "mon_down": "Service unreachable: {name}", "cert_out": "Certificate expired: {name}", "cert_exp": "Certificate expiring soon: {name}, {value} d",
           "test": "Test message: alerts are getting through", "over": "Over: "},
}


class _Blank(dict):
    def __missing__(self, k):
        return ""


def text(kind, data, lang, resolved=False):
    t = TEXT.get(lang, TEXT["en"])
    if kind == "cert_exp" and data.get("value", 0) < 0:
        kind = "cert_out"
    return ((t["over"] if resolved else "") + t[kind].format_map(_Blank(data))).strip()


def payload(channel, url, kind, sev, data, resolved, lang):
    t = text(kind, data, lang, resolved)
    if channel == "ntfy":
        return url, {"Title": "NetStat Ubi", "Priority": "3" if resolved else {"bad": "5", "warn": "4"}.get(sev, "3"),
                     "Tags": "white_check_mark" if resolved else {"bad": "rotating_light", "warn": "warning"}.get(sev, "information_source")}, t.encode()
    if channel == "discord":
        d = {"username": "NetStat Ubi", "content": ("✅ " if resolved else {"bad": "🔴 ", "warn": "🟠 "}.get(sev, "🔵 ")) + t, "allowed_mentions": {"parse": []}}
    else:
        d = {"app": "netstat-ubi", "kind": kind, "severity": sev, "resolved": resolved, "text": t, "data": data}
    return url, {"Content-Type": "application/json"}, json.dumps(d, ensure_ascii=False).encode()


class Alerts:
    def __init__(self, conf, store, notify, clock=time.time):
        self.conf, self.store, self.notify, self.clock = conf, store, notify, clock
        self.state, self.last, self.wan, self.lock = {}, {}, None, threading.Lock()
        for a in store.alerts(1000):
            if a["end"] is None:
                store.alert_close(a["i"])

    def rule(self, kind):
        sev, value, hold = RULES[kind]
        r = self.conf["alerts"]["rules"].get(kind, {})
        return {"on": r.get("on", True), "sev": sev, "value": r.get("value", value), "hold": r.get("hold", hold)}

    def rules(self):
        return {k: self.rule(k) for k in RULES}

    def active(self):
        with self.lock:
            return [{"kind": k, "sev": s["sev"], "dev": d, "data": s["data"], "t": s["t"]} for (k, d), s in self.state.items() if s["id"]]

    def _send(self, kind, sev, dev, data, now):
        """Un même sujet n'est pas renvoyé avant la fin du délai de répit."""
        if now - self.last.get((kind, dev), 0) < self.conf["alerts"]["cooldown"] * 60:
            return False
        self.last[kind, dev] = now
        self.notify(kind, sev, data, False)
        return True

    def _event(self, kind, dev, data, now):
        r = self.rule(kind)
        if r["on"] and self._send(kind, r["sev"], dev, data, now):
            self.store.alert_close(self.store.alert_open(kind, r["sev"], dev, data))

    def _facts(self, f):
        """Conditions vraies en ce moment, et familles dont on ne sait rien (source muette) : celles-là gardent leur état."""
        on, blind = {}, set()
        v = lambda k: self.rule(k)["value"]
        if f["wans"] is None:
            blind |= {"wan_down", "wan_lat"}
        for w in f["wans"] or ():
            if not w["up"] and w.get("ever", True):
                on["wan_down", w["id"]] = {"name": w["name"]}
            if w.get("lat") and w["lat"] > v("wan_lat"):
                on["wan_lat", w["id"]] = {"name": w["name"], "value": w["lat"]}
        g = f["gateway"]
        if g is None:
            blind |= {"gw_cpu", "gw_temp"}
        for kind, k in (("gw_cpu", "cpu"), ("gw_temp", "temp")):
            if (g or {}).get(k) and g[k] >= v(kind):
                on[kind, ""] = {"value": g[k]}
        if f["aps"] is None:
            blind.add("ap_down")
        for a in f["aps"] or ():
            if a["up"] is False:
                on["ap_down", a["id"]] = {"name": a["name"]}
        if f["burst"] >= max(1, v("burst")):
            on["burst", ""] = {"value": f["burst"]}
        if f["silent"] >= max(1, v("silent")) * 60:
            on["silent", ""] = {"value": int(f["silent"] // 60)}
        for name, err in f["sources"].items():
            if err:
                on["source", name] = {"name": name, "code": err}
        if f["disk"]:
            on["disk", ""] = {}
        m = f.get("monitors") or {}
        for x in m.get("down", ()):
            on["mon_down", x["id"]] = {"name": x["name"]}
        for x in m.get("certs", ()):
            # un certificat court se renouvelle bien après le seuil habituel : on n'alerte que dans son dernier quart
            if x["days"] <= min(v("cert_exp"), (x.get("life") or 1e9) / 4):
                on["cert_exp", x["id"]] = {"name": x["name"], "value": x["days"]}
        return on, blind

    def check(self, f):
        now = self.clock()
        with self.lock:
            for d in f["new"]:
                self._event("new_dev", d["id"], {"name": d["name"], "ip": d.get("ip", "")}, now)
            for d in f["lan_out"]:
                self._event("lan_out", d["id"], {"name": d["name"]}, now)
            act = next((w for w in f["wans"] or () if w.get("active")), None)
            if act:
                if self.wan and self.wan != act["id"]:
                    self._event("wan_switch", act["id"], {"name": act["name"]}, now)
                self.wan = act["id"]
            on, blind = self._facts(f)
            for key, data in on.items():
                r = self.rule(key[0])
                if not r["on"]:
                    continue
                s = self.state.setdefault(key, {"since": now, "id": None, "sent": False})
                s.update(data=data, sev=r["sev"])
                if not s["id"] and now - s["since"] >= r["hold"]:
                    s["id"], s["t"] = self.store.alert_open(key[0], r["sev"], key[1], data), int(now * 1000)
                    s["sent"] = self._send(key[0], r["sev"], key[1], data, now)
            for key in [k for k in self.state if k not in on or not self.rule(k[0])["on"]]:
                quiet = not self.rule(key[0])["on"]
                if key[0] in blind and not quiet:
                    continue
                s = self.state.pop(key)
                if s["id"]:
                    self.store.alert_close(s["id"])
                    if s["sent"] and not quiet:
                        self.notify(key[0], s["sev"], s["data"], True)


class Notifier:
    """Envoi en arrière-plan : une adresse lente ne retarde jamais le reste."""
    def __init__(self, conf):
        self.conf, self.q, self.errors = conf, queue.Queue(200), {}

    def __call__(self, kind, sev, data, resolved):
        for name, c in self.conf["alerts"]["channels"].items():
            if c["on"] and c["url"]:
                try:
                    self.q.put_nowait((name, kind, sev, data, resolved))
                except queue.Full:
                    self.errors[name] = "full"

    def send(self, name, kind, sev, data, resolved):
        url, head, body = payload(name, self.conf["alerts"]["channels"][name]["url"], kind, sev, data, resolved, "fr" if self.conf["lang"] == "fr" else "en")
        i = url.index("/", 8) if "/" in url[8:] else len(url)
        c = Client(url[:i], timeout=8, pin="ca")
        try:
            c.send("POST", url[i:] or "/", body, {"User-Agent": "netstat-ubi", **head})
            self.errors.pop(name, None)
        except Exception as x:
            self.errors[name] = code(x)
        finally:
            c.close()
        return self.errors.get(name)

    def loop(self, stop):
        while not stop.is_set():
            try:
                self.send(*self.q.get(timeout=.5))
            except queue.Empty:
                pass
