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
        return {"meta": {"rc": "ok"}, "data": list(dev if path.endswith("device") else sta if path.endswith("sta") else HEALTH)}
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

    def test_clients(self):
        a, b = self.n["clients"]
        self.assertEqual((a["name"], a["ip"], a["down"], a["upl"], a["band"], a["ap"], a["sig"]), ("Téléphone", "192.168.1.20", 2.0, .1, "5", "Salon", -55))
        self.assertEqual((b["name"], b["ip"], b["wired"], b["down"], b["sw"], b["port"], b["fixed"]), ("nas", "192.168.1.30", True, 8.0, "Switch", 1, True))
        self.assertEqual(self.n["vpn"], 2); self.assertEqual(self.n["wifi"], {"Maison": 1})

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
