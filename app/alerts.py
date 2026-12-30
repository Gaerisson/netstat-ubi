"""Alertes : règles à seuil, historique, envoi vers ntfy, Discord, Telegram ou une adresse au choix."""
import json
import threading
import time

from .incidents import bundle
from .net import Client, HttpError, code

TELEGRAM = "https://api.telegram.org"

# réglages d'origine : gravité, seuil (None = sans objet), durée avant déclenchement en secondes
RULES = {
    "wan_down": ("bad", None, 15), "wan_switch": ("warn", None, 0), "wan_lat": ("warn", 100, 60), "gw_cpu": ("warn", 90, 60), "gw_temp": ("bad", 85, 60),
    "ap_down": ("warn", None, 60), "new_dev": ("info", None, 0), "lan_out": ("bad", None, 0), "burst": ("warn", 600, 0), "silent": ("warn", 15, 0),
    "source": ("warn", None, 120), "disk": ("bad", None, 0), "mon_down": ("bad", None, 0), "cert_exp": ("warn", 14, 0), "outage": ("warn", 2, 0),
    "scan": ("warn", 15, 0), "sweep": ("warn", 20, 0), "inner": ("bad", 20, 0), "flood": ("bad", 3000, 0), "risky": ("warn", None, 0), "ips": ("warn", None, 0),
    "c2": ("bad", None, 0), "malware": ("bad", None, 0), "beacon": ("warn", None, 0), "spam": ("warn", None, 0), "dga": ("warn", 30, 0), "exfil": ("warn", 5, 0), "intel_old": ("warn", None, 0),
    "audit": ("warn", None, 0),
}
NAMES = {"feodo": "Feodo Tracker", "drop4": "Spamhaus DROP (IPv4)", "drop6": "Spamhaus DROP (IPv6)", "urlhaus": "URLhaus", "threatfox": "ThreatFox"}
# constats de l'audit qui méritent un message : les autres sont déjà couverts par une règle, ou ne pressent pas
FOUND = {
    "telnet": ("{name} accepte Telnet, qui transmet les mots de passe en clair", "{name} accepts Telnet, which sends passwords in clear text"),
    "web": ("{name} demande un mot de passe sans chiffrement", "{name} asks for a password without encryption"),
    "tls": ("{name} accepte un chiffrement dépassé", "{name} accepts outdated encryption"),
    "late": ("{name} présente un certificat expiré", "{name} shows an expired certificate"),
    "desk": ("{name} accepte la prise en main à distance", "{name} accepts remote control"),
    "base": ("{name} expose {what} au réseau", "{name} exposes {what} to the network"),
    "newport": ("{name} a ouvert un nouveau port", "{name} opened a new port"),
    "factory": ("{name} : avez-vous changé son mot de passe d'usine ?", "{name}: did you change its factory password?"),
    "admin": ("{name} reçoit une prise en main depuis Internet", "{name} is reachable for remote control from the Internet"),
    "upnp": ("La passerelle ouvre des ports à la demande (UPnP)", "The gateway opens ports on request (UPnP)"),
}
TEXT = {
    "fr": {"wan_down": "Connexion Internet coupée : {name}", "wan_switch": "Internet passe maintenant par {name}", "wan_lat": "Latence élevée sur {name} : {value} ms",
           "gw_cpu": "Processeur de la passerelle à {value} %", "gw_temp": "Passerelle à {value} °C", "ap_down": "Équipement hors ligne : {name}",
           "new_dev": "Nouvel appareil sur le réseau : {name} {ip}", "lan_out": "{name} a atteint Internet alors qu'il doit rester en local",
           "burst": "{value} connexions bloquées en une minute", "silent": "Aucun journal du pare-feu depuis {value} min", "source": "Source injoignable : {name}",
           "disk": "Écriture impossible sur le disque", "mon_down": "Service injoignable : {name}", "outage": "Panne signalée chez {name}", "cert_out": "Certificat expiré : {name}", "cert_exp": "Certificat bientôt expiré : {name}, {value} j",
           "scan": "Balayage de ports par {name} : {count} ports essayés, dont au moins un ouvert", "sweep": "Balayage d'adresses par {name} sur le port {port}",
           "inner": "{name} explore le réseau : {count} cibles en quelques minutes", "flood": "Rafale entrante : {value} connexions en une minute, {sources} sources",
           "risky": "{name} contacte pour la première fois {dst} sur le port {port}", "ips": "Menace vue par la passerelle, non bloquée : {name}",
           "c2": "{name} cherche à joindre {dst}, adresse signalée malveillante", "malware": "{name} demande {dom}, domaine signalé malveillant",
           "beacon": "{name} contacte {dst} à intervalles réguliers", "spam": "{name} contacte de nombreux serveurs de courrier (port 25)",
           "dga": "{name} demande des domaines inexistants : {count} en peu de temps", "exfil": "Envoi inhabituel par {name} : {value} Go",
           "intel_old": "Liste de réputation trop ancienne : {name}",
           "weekly": "Résumé de la semaine. Alertes graves : {bad}, à surveiller : {warn}, pour information : {info}. Note de sécurité : {score}/100. Problèmes à traiter : {open}. Menaces à regarder : {threats}.",
           "audit": "Point de sécurité à corriger : {name}", "more": "et {n} autres", "test": "Message d'essai : les alertes arrivent bien", "over": "Terminé : "},
    "en": {"wan_down": "Internet connection down: {name}", "wan_switch": "Internet now goes through {name}", "wan_lat": "High latency on {name}: {value} ms",
           "gw_cpu": "Gateway processor at {value}%", "gw_temp": "Gateway at {value} °C", "ap_down": "Equipment offline: {name}",
           "new_dev": "New device on the network: {name} {ip}", "lan_out": "{name} reached the Internet although it must stay local",
           "burst": "{value} blocked connections within a minute", "silent": "No firewall log for {value} min", "source": "Source unreachable: {name}",
           "disk": "Cannot write to the disk", "mon_down": "Service unreachable: {name}", "outage": "Outage reported by {name}", "cert_out": "Certificate expired: {name}", "cert_exp": "Certificate expiring soon: {name}, {value} d",
           "scan": "Port scan by {name}: {count} ports tried, at least one open", "sweep": "Address sweep by {name} on port {port}",
           "inner": "{name} is probing the network: {count} targets within minutes", "flood": "Inbound burst: {value} connections within a minute, {sources} sources",
           "risky": "{name} contacts {dst} on port {port} for the first time", "ips": "Threat seen by the gateway, not blocked: {name}",
           "c2": "{name} is trying to reach {dst}, an address reported as malicious", "malware": "{name} is asking for {dom}, a domain reported as malicious",
           "beacon": "{name} contacts {dst} at regular intervals", "spam": "{name} contacts many mail servers (port 25)",
           "dga": "{name} is asking for domains that do not exist: {count} in a short time", "exfil": "Unusual upload by {name}: {value} GB",
           "intel_old": "Reputation list too old: {name}",
           "weekly": "Weekly summary. Serious alerts: {bad}, to watch: {warn}, for information: {info}. Security score: {score}/100. Issues to fix: {open}. Threats to review: {threats}.",
           "audit": "Security issue to fix: {name}", "more": "and {n} more", "test": "Test message: alerts are getting through", "over": "Over: "},
}


SEV, BRIEF = ("info", "warn", "bad"), 3600
LINES, ROOM, HELD = 20, 1800, 200       # lignes et caractères d'un message groupé, alertes gardées par canal
SAID = {400: "tg_chat", 401: "tg_token", 404: "tg_token", 403: "tg_blocked", 409: "tg_hook"}     # refus de Telegram


class _Blank(dict):
    def __missing__(self, k):
        return ""


def text(kind, data, lang, resolved=False):
    t = TEXT.get(lang, TEXT["en"])
    if kind == "cert_exp" and data.get("value", 0) < 0:
        kind = "cert_out"
    words = FOUND[data["k"]][lang != "fr"] if kind == "audit" and data.get("k") in FOUND else t[kind]
    return ((t["over"] if resolved else "") + words.format_map(_Blank(data))).strip()


def _wrap(channel, to, t, sev, resolved):
    """Un texte tel que le canal l'attend. to : l'adresse, ou {"token", "chat"} pour Telegram."""
    if channel == "ntfy":
        return to, {"Title": "NetStat Ubi", "Priority": "3" if resolved else {"bad": "5", "warn": "4"}.get(sev, "3"),
                    "Tags": "white_check_mark" if resolved else {"bad": "rotating_light", "warn": "warning"}.get(sev, "information_source")}, t.encode()
    if channel == "telegram":
        chat = to["chat"]
        to, d = f"{TELEGRAM}/bot{to['token']}/sendMessage", {"chat_id": chat if chat[:1] == "@" else int(chat), "text": t, "link_preview_options": {"is_disabled": True}}
    else:
        d = {"username": "NetStat Ubi", "content": t, "allowed_mentions": {"parse": []}}
    return to, {"Content-Type": "application/json"}, json.dumps(d, ensure_ascii=False).encode()


def _icon(sev, resolved):
    return "✅ " if resolved else {"bad": "🔴 ", "warn": "🟠 "}.get(sev, "🔵 ")


def payload(channel, to, kind, sev, data, resolved, lang):
    t = text(kind, data, lang, resolved)
    if channel == "webhook":
        d = {"app": "netstat-ubi", "kind": kind, "severity": sev, "resolved": resolved, "text": t, "data": data}
        return to, {"Content-Type": "application/json"}, json.dumps(d, ensure_ascii=False).encode()
    return _wrap(channel, to, t if channel == "ntfy" else _icon(sev, resolved) + t, sev, resolved)


def digest(channel, to, items, more, lang):
    """Plusieurs alertes, ou une alerte retardée, en un seul message daté."""
    l, size = [], 0
    for x in items[:LINES]:
        line = time.strftime("%H:%M ", time.localtime(x["t"])) + _icon(x["sev"], x["over"]) + text(x["kind"], x["data"], lang, x["over"])[:300]
        if size + len(line) > ROOM:
            break
        l.append(line)
        size += len(line) + 1
    more += len(items) - len(l)
    if more:
        l.append(TEXT[lang]["more"].format(n=more))
    live = [x["sev"] for x in items if not x["over"]]
    return _wrap(channel, to, "\n".join(l), max(live, key=SEV.index, default="info"), not live)


def slot(c, last, now):
    """Moment du résumé hebdomadaire s'il est dû : passé depuis moins de douze heures et pas encore envoyé."""
    if not c["on"]:
        return None
    d = time.localtime(now)
    for back in (0, 1):
        t = time.mktime((d.tm_year, d.tm_mon, d.tm_mday - back, c["hour"], 0, 0, 0, 0, -1))
        if time.localtime(t).tm_wday == c["day"] and 0 <= now - t < 12 * 3600 and last < t:
            return t
    return None


class Alerts:
    def __init__(self, conf, store, notify, clock=time.time):
        self.conf, self.store, self.notify, self.clock = conf, store, notify, clock
        self.state, self.last, self.wan, self.lock = {}, {}, None, threading.Lock()
        self.brief = []     # alertes d'un instant, gardées le temps de couvrir les écrans
        self.mute, self.known, self.born = store.mutes(), set(), clock()     # known : déjà vues avant un redémarrage
        for a in store.alerts(1000):
            if a["end"] is None:
                store.alert_close(a["i"])
                if a["ack"]:
                    self.known.add((a["kind"], a["dev"]))

    def rule(self, kind):
        sev, value, hold = RULES[kind]
        r = self.conf["alerts"]["rules"].get(kind, {})
        return {"on": r.get("on", True), "sev": sev, "value": r.get("value", value), "hold": r.get("hold", hold)}

    def rules(self):
        return {k: self.rule(k) for k in RULES}

    def active(self):
        with self.lock:
            return [{"i": s["id"], "kind": k, "sev": s["sev"], "dev": d, "data": s["data"], "t": s["t"], "ack": bool(s.get("ack")), "until": self._muted(k, d) * 1000}
                    for (k, d), s in self.state.items() if s["id"]]

    def _muted(self, kind, dev):
        until = self.mute.get((kind, dev), 0)
        return until if until > self.clock() else 0

    def snooze(self, kind, dev, hours):
        """Met un sujet en veille : il s'écrit toujours dans l'historique, mais n'envoie rien et ne couvre aucun écran."""
        until = int(self.clock() + hours * 3600) if hours else 0
        with self.lock:
            self.store.mute_set(kind, dev, until)
            self.mute = self.store.mutes()

    def seen(self, ids, on):
        with self.lock:
            n = self.store.alert_ack(ids, on)
            for s in self.state.values():
                if s["id"] in ids:
                    s["ack"] = on
            if on:
                self.brief = [a for a in self.brief if a["i"] not in ids]
        return n > 0

    def incidents(self):
        with self.lock:
            return bundle(self.store.alerts(500), int(self.clock() * 1000), dict(self.mute))

    def wall(self):
        """Alertes qui couvrent les écrans d'affichage : la plus grave, puis la plus récente, en premier."""
        w, now = self.conf["alerts"]["wall"], self.clock()
        if not w["on"]:
            return []
        def shown(a, brief):
            want = self.conf["alerts"]["rules"].get(a["kind"], {}).get("wall", "")
            if want == "no" or want != "yes" and SEV.index(a["sev"]) < SEV.index(w["min"]):
                return False
            limit = w["secs"] or (BRIEF if brief else 0)
            return not limit or now - a["t"] / 1000 <= limit
        with self.lock:
            self.brief = [a for a in self.brief if now - a["t"] / 1000 <= BRIEF]
            l = [{"kind": k, "sev": s["sev"], "dev": d, "data": s["data"], "t": s["t"]} for (k, d), s in self.state.items() if s["id"] and not s.get("ack") and not self._muted(k, d)]
            l = [a for a in l if shown(a, False)] + [a for a in self.brief if shown(a, True) and not self._muted(a["kind"], a["dev"])]
        return sorted(l, key=lambda a: (SEV.index(a["sev"]), a["t"]), reverse=True)[:20]

    def ack(self, items):
        """Vu : l'alerte quitte tous les écrans mais reste en cours. Une nouvelle ouverture la remontre."""
        n, ids = 0, []
        with self.lock:
            for a in items:
                s = self.state.get((a["kind"], a["dev"]))
                if s and s["id"] and s["t"] == a["t"] and not s.get("ack"):
                    s["ack"] = True
                    ids.append(s["id"])
                    n += 1
                kept = [x for x in self.brief if (x["kind"], x["dev"], x["t"]) != (a["kind"], a["dev"], a["t"])]
                n += len(self.brief) - len(kept)
                ids += [x["i"] for x in self.brief if x not in kept]
                self.brief = kept
            self.store.alert_ack(ids)
        return n > 0

    def _send(self, kind, sev, dev, data, now):
        """Un même sujet n'est pas renvoyé avant la fin du délai de répit."""
        if now - self.last.get((kind, dev), 0) < self.conf["alerts"]["cooldown"] * 60:
            return False
        self.last[kind, dev] = now
        if not self._muted(kind, dev):
            self.notify(kind, sev, data, False)
        return True

    def found(self, l):
        """Constats de l'audit apparus à l'instant : un message chacun, avec leur propre gravité."""
        now = self.clock()
        with self.lock:
            for x in l:
                self._event("audit", x["key"], {"k": x["k"], "name": x.get("name") or x.get("ip") or "", "what": x.get("what") or ""}, now, x["sev"])

    def _event(self, kind, dev, data, now, sev=None):
        r = self.rule(kind)
        r["sev"] = sev or r["sev"]
        if r["on"] and self._send(kind, r["sev"], dev, data, now):
            i = self.store.alert_open(kind, r["sev"], dev, data)
            self.store.alert_close(i)
            self.brief = (self.brief + [{"i": i, "kind": kind, "sev": r["sev"], "dev": dev, "data": data, "t": int(now * 1000)}])[-50:]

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
        o = f.get("outages", ())
        if o is None:
            blind.add("outage")
        for x in o or ():
            if x["level"] >= max(1, v("outage")):
                on["outage", x["id"]] = {"name": x["name"], "value": x["level"]}
        o = f.get("intel", ())
        if o is None:
            blind.add("intel_old")
        for x in o or ():
            on["intel_old", x["id"]] = {"name": NAMES.get(x["id"], x["id"])}
        return on, blind

    def check(self, f):
        now = self.clock()
        with self.lock:
            for d in f["new"]:
                self._event("new_dev", d["id"], {"name": d["name"], "ip": d.get("ip", "")}, now)
            for d in f["lan_out"]:
                self._event("lan_out", d["id"], {"name": d["name"]}, now)
            for d in f.get("threats", ()):
                self._event(d["kind"], d["src"], {**d["data"], "name": d["data"]["name"] if d["kind"] == "ips" else d.get("name") or d["src"]}, now)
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
                    s["ack"] = key in self.known and now - self.born < 3600      # déjà vue avant le redémarrage
                    self.known.discard(key)
                    s["held"] = bool(self._muted(*key))
                    if s["ack"]:
                        self.store.alert_ack([s["id"]])
                    elif not s["held"]:
                        s["sent"] = self._send(key[0], r["sev"], key[1], data, now)
                elif s["id"] and s.get("held") and not self._muted(*key):
                    s["held"] = False       # la veille est finie et le souci dure encore
                    s["sent"] = not s.get("ack") and self._send(key[0], r["sev"], key[1], data, now)
            for key in [k for k in self.state if k not in on or not self.rule(k[0])["on"]]:
                quiet = not self.rule(key[0])["on"]
                if key[0] in blind and not quiet:
                    continue
                s = self.state.pop(key)
                if s["id"]:
                    self.store.alert_close(s["id"])
                    if s["sent"] and not quiet and not self._muted(*key):
                        self.notify(key[0], s["sev"], s["data"], True)


class Notifier:
    """Envoi en arrière-plan : une adresse lente ne retarde jamais le reste. Une alerte grave part tout de suite ; les
    autres attendent un instant pour ne faire qu'un message, ou la fin des heures calmes."""
    def __init__(self, conf, clock=time.time):
        self.conf, self.clock, self.errors = conf, clock, {}
        self.box, self.lock = {}, threading.Lock()

    @staticmethod
    def ready(c):
        return bool(c.get("url") or c.get("token") and c.get("chat"))

    def __call__(self, kind, sev, data, resolved):
        for name, c in self.conf["alerts"]["channels"].items():
            if not c["on"] or not self.ready(c) or kind != "weekly" and SEV.index(sev) < SEV.index(c["min"]):
                continue
            x = {"kind": kind, "sev": sev, "data": data, "over": resolved, "hot": sev == "bad" and not resolved, "t": self.clock()}
            with self.lock:
                b = self.box.setdefault(name, {"l": [], "more": 0, "wait": 0, "fails": 0})
                b["l"].append(x)
                if len(b["l"]) > HELD:
                    b["l"].remove(next((y for y in b["l"] if not y["hot"]), b["l"][0]))
                    b["more"] += 1
                if sev == "bad":
                    b["wait"] = 0       # une alerte grave n'attend pas la prochaine reprise

    def quiet(self, now):
        q, h = self.conf["alerts"]["quiet"], time.localtime(now).tm_hour
        a, b = q["from"], q["to"]
        return q["on"] and (a <= h < b if a <= b else h >= a or h < b)

    def flush(self):
        """Envoie ce qui est mûr. Une panne passagère garde les messages et espace les essais."""
        now, group = self.clock(), self.conf["alerts"]["group"]
        for name, b in list(self.box.items()):
            c = self.conf["alerts"]["channels"][name]
            with self.lock:
                if not c["on"] or not self.ready(c):
                    del self.box[name]
                    continue
                if now < b["wait"]:
                    continue
                hot, cool = [x for x in b["l"] if x["hot"]], [x for x in b["l"] if not x["hot"]]
                if self.quiet(now) or not cool or now - cool[0]["t"] < group:
                    cool = []
                more = b["more"] if cool else 0
            for l, n in ((hot, 0), (cool, more)):
                for part in ([x] for x in l) if name == "webhook" else [l] if l else ():
                    if not self._deliver(name, b, part, n, now):
                        break
                if b["wait"] > now:
                    break

    def _deliver(self, name, b, l, more, now):
        x, lang = l[0], self._lang()
        if name == "webhook" or len(l) == 1 and not more and now - x["t"] < 120:
            err, again = self._post(name, lambda to: payload(name, to, x["kind"], x["sev"], x["data"], x["over"], lang))
        else:
            err, again = self._post(name, lambda to: digest(name, to, l, more, lang))
        with self.lock:
            if again:
                b["fails"] += 1
                b["wait"] = now + min(600, 60 * 2 ** (b["fails"] - 1))
                return False
            b["l"] = [y for y in b["l"] if not any(y is z for z in l)]
            b["more"] -= more
            b["fails"] = b["wait"] = 0
        return True

    def _lang(self):
        return "fr" if self.conf["lang"] == "fr" else "en"

    def _post(self, name, build):
        """(motif d'échec ou None, panne passagère). L'adresse porte parfois un secret : elle ne figure dans aucun motif."""
        c = self.conf["alerts"]["channels"][name]
        try:
            self._call("POST", *build(c if name == "telegram" else c["url"]))
        except Exception as x:
            self.errors[name] = self._why(name, x)
            st = x.status if isinstance(x, HttpError) else 0
            return self.errors[name], st == 429 or st >= 500 or self.errors[name] == "unreachable"
        self.errors.pop(name, None)
        return None, False

    @staticmethod
    def _why(name, x):
        return name == "telegram" and isinstance(x, HttpError) and SAID.get(x.status) or code(x)

    @staticmethod
    def _call(method, url, head, body):
        i = url.index("/", 8) if "/" in url[8:] else len(url)
        c = Client(url[:i], timeout=8, pin="ca")
        try:
            return c.send(method, url[i:] or "/", body, {"User-Agent": "netstat-ubi", **head})
        finally:
            c.close()

    def send(self, name, kind, sev, data, resolved):
        return self._post(name, lambda to: payload(name, to, kind, sev, data, resolved, self._lang()))[0]

    def chats(self):
        """Discussions qui ont écrit au bot Telegram depuis un jour, la plus récente d'abord."""
        c = self.conf["alerts"]["channels"]["telegram"]
        if not c["token"]:
            return {"ok": False, "error": "missing"}
        try:
            l, got = json.loads(self._call("GET", f"{TELEGRAM}/bot{c['token']}/getUpdates", {}, None))["result"], {}
            for u in reversed(l):
                for k in ("message", "edited_message", "channel_post", "my_chat_member"):
                    d = u.get(k) if isinstance(u, dict) else None
                    if d:
                        d = d["chat"]
                        name = d.get("title") or " ".join(filter(None, (d.get("first_name"), d.get("last_name")))) or d.get("username") or str(d["id"])
                        got.setdefault(str(int(d["id"])), str(name)[:60])
        except Exception as x:
            return {"ok": False, "error": self._why("telegram", x)}
        return {"ok": True, "chats": [{"id": i, "name": n} for i, n in got.items()][:20]}

    def loop(self, stop):
        while not stop.wait(.5):
            try:
                self.flush()
            except Exception as x:
                print("alertes : envoi interrompu,", type(x).__name__, flush=True)
