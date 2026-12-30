import json, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from app.net import Client, HttpError, code
from app.unifi import Unifi

GW = {"type": "udm", "mac": "02:00:00:00:00:01", "name": "Gateway", "model": "UCGF", "version": "5.0", "upgradable": True, "state": 1, "uptime": 90000,
      "system-stats": {"cpu": "33.5", "mem": "67"}, "temperatures": [{"name": "CPU", "type": "cpu", "value": 61.5}, {"name": "x", "type": "board", "value": 40}],
      "wan1": {"ifname": "eth6", "uplink_ifname": "ppp0", "up": True, "is_uplink": True, "speed": 10000, "latency": 7, "ip": "203.0.113.2", "rx_bytes-r": 1250000, "tx_bytes-r": 125000, "rx_errors": 2},
      "wan2": {"ifname": "eth1", "up": False, "speed": 0}, "active_geo_info": {"WAN": {"isp_name": "Fibre Un"}},
      "uptime_stats": {"WAN": {"availability": 99.9, "latency_average": 8}}, "speedtest-status": {"xput_download": 900.5, "xput_upload": 600, "latency": 5, "rundate": 1800000000, "interface_name": "eth6"}}
AP = {"type": "uap", "mac": "02:00:00:00:00:02", "name": "Salon", "model": "U7", "state": 1, "num_sta": 3, "system-stats": {"cpu": "5", "mem": "40"},
      "radio_table_stats": [{"radio": "ng", "channel": 6, "cu_total": 30, "cu_interf": 10, "satisfaction": 97, "num_sta": 2, "tx_power": 17, "tx_retries_pct": 4.2}],
      "radio_table": [{"radio": "ng", "ht": 20}]}
SW = {"type": "usw", "mac": "02:00:00:00:00:03", "name": "Switch", "state": 0, "port_table": [{"port_idx": 1, "name": "Port 1", "up": True, "speed": 2500, "poe_power": "3.1", "rx_bytes-r": 125000, "tx_bytes-r": 0, "rx_errors": 1}]}
WIFI = {"mac": "02:00:00:00:01:01", "ip": "192.168.1.20", "name": "Téléphone", "hostname": "phone", "oui": "Acme", "is_wired": False, "essid": "Maison", "ap_mac": AP["mac"], "channel": 36, "radio": "na",
        "signal": -55, "satisfaction": 98, "uptime": 50, "tx_bytes-r": 250000, "rx_bytes-r": 12500, "tx_bytes": 10, "rx_bytes": 5}
WIRED = {"mac": "02:00:00:00:01:02", "last_ip": "192.168.1.30", "hostname": "nas", "is_wired": True, "wired-tx_bytes-r": 1000000, "wired-rx_bytes-r": 0, "last_uplink_name": "Switch", "sw_port": 1, "use_fixedip": True}
HEALTH = [{"subsystem": "vpn", "remote_user_num_active": 2}, {"subsystem": "wan", "status": "ok"}]


def api(dev=(GW, AP, SW), sta=(WIFI, WIRED)):
    def fetch(path):
        return {"meta": {"rc": "ok"}, "data": list(dev if path.endswith("device") else [d for d in dev if d["mac"] == path.rsplit("/", 1)[1]] if "/device/" in path else sta if path.endswith("sta") else HEALTH)}
    return fetch


def tests(u):
    u.poll()
    return [w["test"] for w in u.net["wans"]]


class Honeypots(unittest.TestCase):
    def read(self, *rows):
        seen = []
        def fetch(path):
            seen.append(path)
            return {"meta": {"rc": "ok"}, "data": list(rows)}
        return Unifi("https://x", "k", fetch=fetch).honeypots(), seen

    def test_addresses(self):
        l, seen = self.read({"key": "mgmt", "x_ssh_password": "secret"},
                            {"key": "ips", "honeypot_enabled": True, "honeypot": [{"ip_address": "192.0.2.90"}, {"ip_address": "192.0.2.90"}, {"ip_address": "2001:db8::9"}]})
        self.assertEqual((l, seen), (["192.0.2.90", "2001:db8::9"], ["/api/s/default/get/setting"]))

    def test_none_when_off_or_empty(self):
        self.assertEqual(self.read({"key": "ips", "honeypot_enabled": False, "honeypot": [{"ip_address": "192.0.2.90"}]})[0], [])
        self.assertEqual(self.read({"key": "ips", "honeypot_enabled": True})[0], [])

    def test_an_unexpected_shape_is_never_read_as_none(self):
        for rows in ((), ({"key": "ips"},), ({"key": "ips", "honeypot_enabled": True, "honeypot": [{"ip": "192.0.2.90"}]},), ({"key": "ips", "honeypot_enabled": True, "honeypot": "x"},)):
            with self.assertRaises(ValueError, msg=str(rows)): self.read(*rows)


class Everything(unittest.TestCase):
    """Ce que la passerelle sait en plus : opérateur, stockage, noms et notes des appareils connus."""
    def read(self, users=(), dev=None, sta=(WIFI, WIRED), fail=False):
        base, self.asked = api(dev or (GW, AP, SW), sta), []
        def fetch(path):
            if path.endswith("rest/user"):
                self.asked.append(path)
                if fail: raise HttpError(403)
                return {"meta": {"rc": "ok"}, "data": list(users)}
            return base(path)
        self.u = Unifi("https://x", "k", fetch=fetch); self.u.poll()
        return self.u.net

    def test_operator(self):
        g = {**GW, "active_geo_info": {"WAN": {"isp_name": "Fibre Un", "isp_organization": "Fibre Un SA", "asn": 64500, "city": "Lyon", "country_name": "France", "country_code": "FR"}}}
        a, b = self.read(dev=(g, AP, SW))["wans"]
        self.assertEqual((a["asn"], a["org"], a["city"], a["country"]), (64500, "Fibre Un SA", "Lyon", "FR"))
        self.assertEqual((b["asn"], b["org"], b["city"], b["country"]), (None, "", "", ""))

    def test_gateway_details(self):
        g = {**GW, "storage": [{"name": "Data", "mount_point": "/data", "size": 1000, "used": 250}, {"name": "?", "size": 0, "used": 0}, "x"],
             "sys_stats": {"loadavg_1": "1.25", "loadavg_5": "0.5", "loadavg_15": "0.4", "mem_total": 4000, "mem_used": 1000}}
        n = self.read(dev=(g, AP, SW))["gateway"]
        self.assertEqual(n["disks"], [{"name": "Data", "size": 1000, "used": 250}])
        self.assertEqual((n["load"], n["ram"]), ([1.25, .5, .4], 4000))
        self.assertEqual(n["temps"], [{"name": "CPU", "v": 61.5}, {"name": "x", "v": 40.0}])
        n = self.read()["gateway"]
        self.assertEqual((n["disks"], n["load"], n["ram"]), ([], None, None))

    def test_picture_number(self):
        n = self.read(sta=({**WIFI, "dev_id": 12, "dev_id_override": 34}, {**WIRED, "dev_id": 12}, {**WIRED, "mac": "02:00:00:00:01:03", "dev_id": -1}))
        self.assertEqual([c["dev"] for c in n["clients"]], [34, 12, None])

    def test_names_and_notes_come_from_the_known_devices(self):
        n = self.read([{"mac": WIRED["mac"].upper(), "name": "Stockage", "note": "Au grenier"}, {"mac": WIFI["mac"], "name": "Vieux nom", "note": "x" * 900}, {"name": "sans adresse"}])
        a, b = n["clients"]
        self.assertEqual((a["name"], b["name"], b["note"], len(a["note"])), ("Téléphone", "Stockage", "Au grenier", 500))
        self.u.poll(); self.assertEqual(len(self.asked), 1)      # la table n'est pas relue à chaque relevé

    def test_known_devices_are_optional(self):
        n = self.read(fail=True); self.assertEqual([(c["name"], c["note"]) for c in n["clients"]], [("Téléphone", ""), ("nas", "")])
        self.u.poll(); self.assertEqual(len(self.asked), 1)

    def test_a_note_just_written_is_read_again(self):
        self.read(); self.u.stale(); self.u.poll(); self.assertEqual(len(self.asked), 2)

    def test_access_point_history(self):
        self.read(); m = self.u.measures(); k = AP["mac"]
        self.assertEqual({x: v for x, v in m.items() if x.startswith("ap")}, {f"apn:{k}": 3, f"apu:{k}:2.4": 30, f"api:{k}:2.4": 10, f"apr:{k}:2.4": 4.2})
        self.assertNotIn(f"apn:{k}", (self.read(dev=(GW, {**AP, "state": 0}, SW)), self.u.measures())[1])


class Shape(unittest.TestCase):
    def setUp(self):
        self.u = Unifi("https://x", "k", fetch=api()); self.u.poll(); self.n = self.u.net

    def test_gateway_and_two_isps(self):
        g = self.n["gateway"]; self.assertEqual((g["cpu"], g["mem"], g["temp"], g["update"]), (33.5, 67.0, 61.5, True))
        a, b = self.n["wans"]
        self.assertEqual((a["id"], a["isp"], a["up"], a["active"], a["down"], a["upl"], a["lat"], a["errors"]), ("WAN", "Fibre Un", True, True, 10.0, 1.0, 7.0, 2))
        self.assertEqual((a["test"]["down"], a["test"]["up"]), (900.5, 600.0)); self.assertEqual((b["id"], b["up"], b["ifaces"]), ("WAN2", False, ["eth1"]))
        self.assertEqual([self.u.wan_of(i) for i in ("ppp0", "eth6", "eth1", "br0", "")], ["WAN", "WAN", "WAN2", "", ""])

    def test_access_points_and_switches(self):
        self.assertEqual(self.n["aps"][0]["radios"], [{"band": "2.4", "ch": 6, "bw": 20, "pw": 17, "util": 30, "interf": 10, "sat": 97, "n": 2, "retry": 4.2}])
        s = self.n["switches"][0]; self.assertFalse(s["up"]); self.assertEqual((s["ports"][0]["down"], s["ports"][0]["poe"]), (0.0, 3.1))

    def test_neighbours_are_counted_without_their_names(self):
        base, seen = api(), []
        def fetch(path, *a, **k):
            if not path.endswith("/stat/rogueap"):
                return base(path, *a, **k)
            seen.append(path)
            x = {"essid": "Chez Voisin", "radio": "na", "channel": 36, "signal": -70, "age": 30}
            return {"meta": {"rc": "ok"}, "data": [{**x, "bssid": "02:00:00:00:09:01"}, {**x, "bssid": "02:00:00:00:09:01", "signal": -60}, {**x, "bssid": "02:00:00:00:09:02", "signal": -80},
                    {**x, "bssid": "02:00:00:00:09:03", "age": 900000}, {**x, "bssid": "02:00:00:00:09:04", "channel": None}, "?"]}
        u = Unifi("https://x", "k", fetch=fetch); u.poll(); u.poll()
        self.assertEqual((u.net["near"], len(seen)), ([{"band": "5", "ch": 36, "n": 2, "sig": -60}], 1)); self.assertNotIn("Voisin", str(u.net))

    def test_neighbours_refused(self):
        base, seen = api(), []
        def fetch(path, *a, **k):
            if path.endswith("/stat/rogueap"):
                seen.append(path); raise HttpError(403)
            return base(path, *a, **k)
        u = Unifi("https://x", "k", fetch=fetch); u.poll(); u.poll()
        self.assertEqual((u.net["near"], len(seen), len(u.net["aps"])), (None, 1, 1))

    def test_attachments(self):
        up = {"uplink": {"type": "wire", "uplink_mac": GW["mac"].upper(), "uplink_remote_port": 5, "speed": 2500}}
        u = Unifi("https://x", "k", fetch=api(({**GW, "port_table": SW["port_table"]}, {**AP, **up}, {**SW, **up}), ({**WIFI}, {**WIRED, "sw_mac": SW["mac"]}))); u.poll(); n = u.net
        self.assertEqual([(d["uplink"]["mac"], d["uplink"]["port"]) for d in (n["aps"][0], n["switches"][0])], [(GW["mac"], 5)] * 2)
        self.assertEqual((n["gateway"]["ports"][0]["speed"], [c["via"] for c in n["clients"]]), (2500, [AP["mac"], SW["mac"]]))

    def test_clients(self):
        a, b = self.n["clients"]
        self.assertEqual((a["name"], a["ip"], a["down"], a["upl"], a["band"], a["ap"], a["sig"]), ("Téléphone", "192.168.1.20", 2.0, .1, "5", "Salon", -55))
        self.assertEqual((b["name"], b["ip"], b["wired"], b["down"], b["sw"], b["port"], b["fixed"]), ("nas", "192.168.1.30", True, 8.0, "Switch", 1, True))
        self.assertEqual(self.n["vpn"], 2); self.assertEqual(self.n["wifi"], {"Maison": 1})

    def test_client_vlan(self):
        got = []
        for v in ({"vlan": 20}, {}, {"vlan": 0}, {"vlan": "abc"}):
            u = Unifi("https://x", "k", fetch=api(sta=[{**WIRED, **v}])); u.poll(); got.append(u.net["clients"][0]["vlan"])
        self.assertEqual(got, [20, None, None, None])

    def test_access_point_details(self):
        ap = {**AP, "ip": "192.168.1.5", "satisfaction": 96, "guest-num_sta": 1, "rx_bytes": 7, "tx_bytes": 9, "rx_bytes-r": 125000, "tx_bytes-r": 250000,
              "uplink": {"type": "wire", "speed": 2500, "uplink_device_name": "Switch", "uplink_remote_port": 4},
              "vap_table": [{"essid": "Maison", "radio": "na", "channel": 100, "num_sta": 3, "satisfaction": 97, "avg_client_signal": -58}, {"essid": "Maison", "radio": "ng", "up": False}]}
        u = Unifi("https://x", "k", fetch=api([GW, ap])); u.poll(); a = u.net["aps"][0]
        self.assertEqual((a["ip"], a["sat"], a["guests"], a["rx"], a["tx"], a["down"], a["upl"]), ("192.168.1.5", 96, 1, 7, 9, 2.0, 1.0))
        self.assertEqual(a["uplink"], {"type": "wire", "name": "Switch", "mac": "", "port": 4, "signal": None, "speed": 2500})
        self.assertEqual(a["ssids"], [{"name": "Maison", "band": "5", "ch": 100, "n": 3, "sat": 97, "sig": -58}])

    def test_isp_monitors(self):
        gw = {**GW, "uptime_stats": {"WAN": {"availability": 99.9, "latency_average": 8, "downtime": 12, "monitors": [{"target": "1.1.1.1", "type": "icmp", "latency_average": 6, "availability": 100}, "junk"]}}}
        u = Unifi("https://x", "k", fetch=api([gw])); u.poll(); w = u.net["wans"][0]
        self.assertEqual((w["mon"], w["downtime"]), ([{"target": "1.1.1.1", "type": "icmp", "lat": 6.0, "avail": 100.0}], 12))

    def test_fingerprint_names_come_from_the_gateway_once(self):
        asked = []; f = api(sta=[{**WIFI, "dev_id": 7, "dev_cat": 44, "dev_vendor": 3, "first_seen": 1700000000, "last_seen": 1800000000}, WIRED])
        table = {"dev_type_ids": {"44": "Smartphone"}, "vendor_ids": {"3": "Acme"}, "dev_ids": {"7": {"name": "Acme One", "dev_type_id": "44"}}}
        def fetch(path):
            asked.append(path); return table if "fingerprint" in path else f(path)
        u = Unifi("https://x", "k", fetch=fetch); u.poll(); u.poll(); a, b = u.net["clients"]
        self.assertEqual((a["model"], a["family"], a["brand"], a["host"], a["first"], a["seen"]), ("Acme One", "Smartphone", "Acme", "phone", 1700000000, 1800000000))
        self.assertEqual((b["model"], b["family"], b["brand"]), ("", "", "")); self.assertEqual(len([p for p in asked if "fingerprint" in p]), 1)

    def test_a_model_picked_by_hand_names_the_device(self):
        """Une caméra choisie à la main gardait l'image choisie, mais le nom « Ring Doorbell » de la détection automatique."""
        auto = {"dev_id": 7, "dev_cat": 44, "dev_vendor": 3}
        table = {"dev_type_ids": {"44": "Smart Device", "57": "Smart Security Camera"}, "vendor_ids": {"3": "Ring", "9": "Acme"},
                 "dev_ids": {"7": {"name": "Ring Doorbell", "dev_type_id": "44", "vendor_id": "3"}, "8": {"name": "Acme C2", "dev_type_id": 57, "vendor_id": "9"}, "10": "x"}}
        for over, want in ((8, ("Acme C2", "Smart Security Camera", "Acme")), (10, ("", "", "")), (99, ("", "", "")), (0, ("Ring Doorbell", "Smart Device", "Ring"))):
            f = api(sta=[{**WIFI, **auto, "dev_id_override": over}])
            u = Unifi("https://x", "k", fetch=lambda p: table if "fingerprint" in p else f(p)); u.poll(); c = u.net["clients"][0]
            self.assertEqual((c["model"], c["family"], c["brand"], c["dev"], c["picked"]), (*want, over or 7, bool(over)), over)
        f = api(sta=[{**WIFI, "dev_id_override": 8}])       # rien reconnu tout seul : le choix suffit
        u = Unifi("https://x", "k", fetch=lambda p: table if "fingerprint" in p else f(p)); u.poll()
        self.assertEqual(u.net["clients"][0]["model"], "Acme C2")

    def test_fingerprint_refused_is_harmless(self):
        f = api(sta=[{**WIFI, "dev_id": 7}])
        for bad in ([], {"dev_ids": []}, None, HttpError(404)):
            def fetch(path):
                if "fingerprint" not in path: return f(path)
                if isinstance(bad, Exception): raise bad
                return bad
            u = Unifi("https://x", "k", fetch=fetch); u.poll(); self.assertEqual((u.net["clients"][0]["model"], u.net["clients"][0]["name"]), ("", "Téléphone"))

    def test_volume_by_application(self):
        use = lambda i, c, n: {"application": i, "category": c, "bytes_received": n, "bytes_transmitted": 0, "total_bytes": n}
        def fetch(path):
            if "/traffic?" in path: return {"client_usage_by_app": [{"client": {"mac": WIFI["mac"].upper()}, "usage_by_app": [use(5, 4, 100), use(262149, 4, 50), use(99, 9, 7), "x"]}, "y"]}
            return {"totalCount": 1, "data": [{"id": 262149, "name": "YouTube"}]}
        u = Unifi("https://x", "k", fetch=fetch)
        self.assertEqual(u.traffic(1000, 2000), {WIFI["mac"]: {"YouTube": 150, "": 7}})

    def test_volume_by_application_absent(self):
        for bad in ({}, [], None, {"client_usage_by_app": []}, {"client_usage_by_app": [{"client": None, "usage_by_app": 3}]}, HttpError(403), KeyError("x")):
            def fetch(path):
                if isinstance(bad, Exception): raise bad
                return bad
            self.assertIsNone(Unifi("https://x", "k", fetch=fetch).traffic(1, 2))

    def test_live_isp_rates_come_from_the_counters(self):
        dev = [json.loads(json.dumps(GW))]; asked = []; f = api(dev); u = Unifi("https://x", "k", fetch=lambda p: asked.append(p) or f(p))
        w = dev[0]["wan1"]; w.update(rx_bytes=1000, tx_bytes=1000); u.poll(); asked.clear()
        a = u.fast(100.)[0]; self.assertEqual((a["id"], a["down"], a["upl"], a["lat"], a["up"]), ("WAN", 10.0, 1.0, 7.0, True)); self.assertEqual(asked, ["/api/s/default/stat/device/" + GW["mac"]])
        w.update(rx_bytes=1000 + 5_000_000, tx_bytes=1000 + 250_000); a = u.fast(102.)[0]; self.assertEqual((a["down"], a["upl"]), (20.0, 1.0))
        a = u.fast(104.)[0]; self.assertEqual((a["down"], a["upl"]), (20.0, 1.0))          # compteur pas encore rafraîchi : dernière valeur gardée
        w["rx_bytes"] += 5_000_000; a = u.fast(106.)[0]; self.assertEqual(a["down"], 10.0)  # et le débit porte sur tout l'intervalle
        w["rx_bytes"] = 5; a = u.fast(108.)[0]; self.assertEqual(a["down"], 10.0)           # redémarrage : jamais de valeur négative
        a = u.fast(130.)[0]; self.assertEqual(a["down"], 10.0)                              # la passerelle ne compte que toutes les 12 s environ
        a = u.fast(150.)[0]; self.assertEqual(a["down"], 0.0)                               # vraiment au repos
        w["up"] = False; a = u.fast(152.)[0]; self.assertEqual((a["up"], a["down"], a["lat"]), (False, None, None))

    def test_live_isp_steady_traffic_never_drops_nor_peaks(self):
        """Compteurs rafraîchis toutes les 12 s, lus toutes les 2 s : 10 Mbit/s restent 10 Mbit/s."""
        dev = [json.loads(json.dumps(GW))]; u = Unifi("https://x", "k", fetch=api(dev)); w = dev[0]["wan1"]; w.update(rx_bytes=0, tx_bytes=0); u.poll(); seen = set()
        for t in range(0, 122, 2):
            w["rx_bytes"] = t // 12 * 12 * 1_250_000; seen.add(u.fast(100. + t)[0]["down"])
        self.assertEqual(seen, {10.0})

    def test_live_isp_waking_up_is_not_exaggerated(self):
        dev = [json.loads(json.dumps(GW))]; u = Unifi("https://x", "k", fetch=api(dev)); w = dev[0]["wan1"]; w.update(rx_bytes=0, tx_bytes=0); u.poll()
        idle = [u.fast(100. + t)[0]["down"] for t in range(0, 200, 2)]; self.assertEqual(set(idle[20:]), {0.0})     # au repos, sans rebond
        w["rx_bytes"] = 12 * 1_250_000; self.assertTrue(0 < u.fast(300.)[0]["down"] <= 10.0)

    def test_empty_speed_test_is_not_a_result(self):
        gw = json.loads(json.dumps(GW)); gw["speedtest-status"] = {"xput_download": 0, "xput_upload": 0, "latency": 0, "rundate": 1800000000, "interface_name": "eth1"}
        self.assertEqual(tests(Unifi("https://x", "k", fetch=api([gw]))), [None, None])

    def test_speed_tests_come_from_the_history_too(self):
        gw = json.loads(json.dumps(GW)); gw["speedtest-status"] = {}; f, asked = api([gw]), []
        row = lambda **k: {"wan_networkgroup": "WAN", "download_mbps": 8000.4, "upload_mbps": 7000, "latency_ms": 3, "time": 1800000000000} | k
        def run(*rows, box="speed_test", dev=gw):
            def fetch(p):
                asked.append(p)
                return {box: {"data": list(rows)}} if "aggregated-dashboard" in p else api([dev])(p)
            return tests(Unifi("https://x", "k", fetch=fetch))
        good = {"down": 8000.4, "up": 7000.0, "ping": 3.0, "t": 1800000000}
        self.assertEqual(run(row(), row(wan_networkgroup="WAN2", download_mbps=0, upload_mbps=0)), [good, None])
        self.assertEqual(run(row(), box="speedtest"), [good, None])
        self.assertEqual(run(row(time=1700000000), row()), [good, None])                                    # le plus récent
        self.assertEqual(run(row(wan_networkgroup=None, interface_name="eth1"))[1], good)                   # rattaché par son interface
        self.assertEqual(run(row(time=None))[0], good | {"t": None})
        self.assertEqual(run(row(time=1700000000), dev=GW)[0]["down"], 900.5)                               # la passerelle en a un plus récent
        for bad in ("x", None, {}, row(download_mbps="x", upload_mbps=None), row(wan_networkgroup="LAN")):
            self.assertEqual(run(bad), [None, None])
        self.assertTrue(any(p.startswith("/v2/api/site/default/aggregated-dashboard?") for p in asked))

    def test_speed_test_history_is_optional_and_not_asked_again_at_once(self):
        n = []
        def fetch(p):
            if "aggregated-dashboard" in p:
                n.append(p); raise HttpError(404, "")
            return api()(p)
        u = Unifi("https://x", "k", fetch=fetch); u.poll(); self.assertEqual(tests(u)[0]["down"], 900.5); self.assertEqual(len(n), 1)

    def test_live_isp_after_a_pause_starts_from_the_gateway_value(self):
        dev = [json.loads(json.dumps(GW))]; u = Unifi("https://x", "k", fetch=api(dev)); w = dev[0]["wan1"]; w.update(rx_bytes=0, tx_bytes=0); u.poll(); u.fast(1.)
        w["rx_bytes"] = 9_000_000_000; self.assertEqual(u.fast(3600.)[0]["down"], 10.0)

    def test_live_isp_without_a_gateway(self):
        u = Unifi("https://x", "k", fetch=api([AP])); self.assertEqual(u.fast(1.), []); u.poll(); self.assertEqual(u.fast(1.), [])

    def test_measures(self):
        m = self.u.measures(); self.assertEqual((m["down:WAN"], m["lat:WAN"], m["cpu"], m["clients"]), (10.0, 7.0, 33.5, 2)); self.assertNotIn("lat:WAN2", m)

    def test_missing_fields_do_not_break(self):
        u = Unifi("https://x", "k", fetch=api([{"type": "ugw"}, {"type": "uap"}, {"type": "usw"}, {}, "junk"], [{}, {"mac": "a"}, None])); u.poll()
        self.assertEqual(len(u.net["wans"]), 0); self.assertEqual(len(u.net["clients"]), 1)

    def test_api_refusal_inside_a_200(self):
        with self.assertRaises(HttpError): Unifi("https://x", "k", fetch=lambda p: {"meta": {"rc": "error", "msg": "api.err.LoginRequired"}, "data": []}).poll()


class Http(unittest.TestCase):
    def setUp(self):
        test = self; self.conns = 0; self.heads = []
        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def setup(self): test.conns += 1; super().setup()
            def log_message(self, *a): pass
            def do_GET(self):
                test.heads.append(self.headers.get("X-API-KEY")); c, b, h = {"/ok": (200, b'{"a":1}', ()), "/moved": (302, b"", [("Location", "/ok")]), "/html": (200, b"<html>", ())}.get(self.path, (401, b"{}", ()))
                self.send_response(c); [self.send_header(*x) for x in h]; self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        self.s = ThreadingHTTPServer(("127.0.0.1", 0), H); self.s.daemon_threads = True; threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.c = Client(f"http://127.0.0.1:{self.s.server_port}", {"X-API-KEY": "k"})

    def tearDown(self): self.c.close(); self.s.shutdown(); self.s.server_close()

    def test_connection_is_reused_and_redirects_are_not_followed(self):
        self.assertEqual([self.c("/ok"), self.c("/ok")], [{"a": 1}] * 2); self.assertEqual(self.conns, 1)
        with self.assertRaises(HttpError) as x: self.c("/moved")
        self.assertEqual(code(x.exception), "http:302"); self.assertEqual(self.c("/ok"), {"a": 1})

    def test_error_codes(self):
        for p, want in (("/no", "auth"), ("/html", "parse")):
            try: self.c(p); self.fail()
            except Exception as x: self.assertEqual(code(x), want)
        self.s.shutdown(); self.s.server_close(); self.c.close()
        try: self.c("/ok"); self.fail()
        except Exception as x: self.assertEqual(code(x), "unreachable")


class Said(unittest.TestCase):
    def test_reason_given_by_the_gateway(self):
        from app.net import said
        self.assertEqual([said(x) for x in (b'{"meta":{"rc":"error","msg":"api.err.NoPermission"}}', b'{"meta":{"msg":"secret 192.0.2.1"}}', b'{"meta":{"msg":5}}', b'[]', b'<html>', b'')],
                         ["api.err.NoPermission", "", "", "", "", ""])

    def test_refusals_reach_the_page_even_with_a_200_answer(self):
        from app.gate import Gate
        for status in (200, 400):
            class H(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def do_GET(self):
                    b = b'{"meta":{"rc":"error","msg":"api.err.FixedIpAlreadyUsedByClient"},"data":[]}'
                    self.send_response(status); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            s = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
            c = Client(f"http://127.0.0.1:{s.server_port}", {})
            try:
                with self.subTest(status=status), self.assertRaises(HttpError) as x: c("/x") if status == 400 else self.gate(Gate, c).read("rest/user")
                self.assertEqual(code(x.exception), "held")
            finally: c.close(); s.shutdown(); s.server_close()

    @staticmethod
    def gate(Gate, c):
        g = Gate.__new__(Gate); g.site = "default"; g._call = lambda m, p, b=None: c(p); return g


if __name__ == "__main__": unittest.main()
