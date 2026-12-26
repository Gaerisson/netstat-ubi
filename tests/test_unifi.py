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
        a = u.fast(130.)[0]; self.assertEqual(a["down"], 0.0)                               # vraiment au repos
        w["up"] = False; a = u.fast(132.)[0]; self.assertEqual((a["up"], a["down"], a["lat"]), (False, None, None))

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


if __name__ == "__main__": unittest.main()
