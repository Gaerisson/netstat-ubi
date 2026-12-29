"""Détection de la passerelle et des compléments : empreintes lues sur de faux services, sans identifiant ni adresse réelle."""
import time, unittest
from urllib.parse import urlsplit
from app.config import Config
from app.modules import detect
from demo.fake import serve
from demo.gateway import Gateway
from tests.test_server import Web

LOGIN = "<!doctype html><title>Login</title>"
SITES = {
    "unifi": {"/api/system": {"hardware": {"shortname": "GW"}, "name": "Passerelle", "mac": "02:00:00:00:00:01"}},
    "adguard": {"/login.html": LOGIN},
    "proxmox": {"/": "<title>pve - Proxmox Virtual Environment</title>"},
    "npm": {"/api/": {"status": "OK", "version": "2.0", "setup": True}},
    "kuma": {"/api/entry-page": {"type": "entryPage", "entryPage": "dashboard"}},
    "ha": {"/manifest.json": {"name": "Home Assistant", "short_name": "Assistant"}},
    "webswitch": {"/": "<title>NETGEAR GS105Ev2</title><input type=hidden id='rand' value='1'>"},
    "portainer": {"/api/status": {"Version": "2.21.4", "InstanceID": "0a0b"}},
}


class Look(unittest.TestCase):
    def site(self, pages, denied=()):
        self.asked = []

        def reply(method, path, body):
            self.asked.append((method, path, body))
            return (200, pages[path]) if path in pages else (401 if path in denied else 404, {})
        return urlsplit(serve(reply)).port

    def look(self, src, pages, denied=()):
        return detect.look("127.0.0.1", {self.site(pages, denied): [("http", src)]})

    def test_each_service_is_recognised_by_what_it_says(self):
        for src, pages in SITES.items():
            with self.subTest(src):
                r = self.look(src, pages, ("/control/status",))
                self.assertEqual([x["src"] for x in r["found"]], [src])
                self.assertTrue(r["found"][0]["url"].startswith("http://127.0.0.1:"))
                self.assertEqual({(m, b) for m, _, b in self.asked}, {("GET", None)})

    def test_another_site_on_the_same_port_is_not_taken_for_it(self):
        for src in SITES:
            with self.subTest(src):
                self.assertIsNone(self.look(src, {"/": "bonjour", "/login.html": LOGIN, "/api/": [], "/api/system": [1], "/api/entry-page": {}, "/api/status": {"Version": "1.2"}, "/manifest.json": {"name": "Autre"}}))

    def test_only_the_model_is_kept_from_the_gateway(self):
        r = self.look("unifi", SITES["unifi"])
        self.assertEqual(r["found"][0]["name"], "Passerelle")
        self.assertNotIn("02:00:00:00:00:01", str(r))

    def test_a_switch_without_snmp_gives_its_model(self):
        self.assertEqual(self.look("webswitch", SITES["webswitch"])["found"][0]["name"], "NETGEAR GS105Ev2")
        self.assertIn(("http", "webswitch"), detect.WHERE[80])

    def test_the_next_scheme_is_tried(self):
        p = self.site(SITES["npm"])
        self.assertEqual(detect.look("127.0.0.1", {p: [("https", "npm"), ("http", "npm")]})["found"][0]["url"], f"http://127.0.0.1:{p}")

    def test_a_closed_port_gives_nothing(self):
        self.assertIsNone(detect.look("127.0.0.1", {1: [("http", "npm")]}))

    def test_the_usual_port_is_left_out_of_the_address(self):
        self.assertEqual([detect.address(*x) for x in (("https", "192.0.2.1", 443), ("http", "192.0.2.1", 80), ("https", "192.0.2.1", 8006))],
                         ["https://192.0.2.1", "http://192.0.2.1", "https://192.0.2.1:8006"])


class Route(Web):
    def prepare(self, path): Config(path).set_open()

    def setUp(self):
        super().setUp()
        self.gw = Gateway(base=lambda p: {"meta": {"rc": "ok"}, "data": []})
        self.app.update({"unifi": {"enabled": True, "url": serve(self.gw.handle), "key": "cle-de-lecture"}})
        self.seen = []; d = self.app.detect; d.rate = 5000
        d.probe = lambda ip, ports=None: self.seen.append(ip) or ({"ip": ip, "found": [{"src": "unifi", "url": "https://" + ip, "name": ""}]} if ip.endswith(".1") else None)

    def go(self, **b):
        r = self.js("POST", "/api/detect", b); end = time.time() + 5
        while self.app.detect.on and time.time() < end: time.sleep(.01)
        return r

    def test_the_gateway_is_looked_for_at_two_addresses_only(self):
        s, d = self.go(net="192.168.9.0/24", gateway=True)
        self.assertEqual((s, d["found"]), (200, [{"src": "unifi", "url": "https://192.168.9.1", "name": ""}]))
        self.assertEqual(sorted(self.seen), ["192.168.9.1", "192.168.9.254"])

    def test_the_extras_search_covers_the_network_without_the_honeypots(self):
        self.gw.settings[1]["honeypot"][0]["ip_address"] = "192.168.9.3"
        self.assertEqual(self.go(net="192.168.9.0/29")[0], 200)
        self.assertEqual(sorted(self.seen), ["192.168.9." + x for x in "12456"])
        d = self.js("GET", "/api/detect")[1]
        self.assertEqual((d["on"], d["done"], d["total"], [x["src"] for x in d["found"]]), (False, 5, 5, ["unifi"]))

    def test_the_gateway_search_skips_honeypots_too(self):
        self.gw.settings[1]["honeypot"][0]["ip_address"] = "192.168.9.254"
        self.go(net="192.168.9.0/24", gateway=True); self.assertEqual(self.seen, ["192.168.9.1"])

    def test_an_unreadable_honeypot_list_asks_first(self):
        self.gw.settings = []
        self.assertEqual(self.go(net="192.168.9.0/29"), (409, {"error": "honeypot"})); self.assertEqual(self.seen, [])
        self.assertEqual(self.go(net="192.168.9.0/29", force=True)[0], 200)

    def test_a_public_or_wrong_network_is_refused(self):
        for net in ("203.0.113.0/24", "10.0.0.0/8", "n'importe quoi", "", None, 7):
            for gw in (True, False):
                with self.subTest(net=net, gw=gw): self.assertEqual(self.go(net=net, gateway=gw)[0], 400)
        self.assertEqual(self.seen, [])

    def test_it_can_be_stopped(self):
        self.app.detect.rate = 5; self.js("POST", "/api/detect", {"net": "192.168.9.0/24"})
        self.assertEqual(self.js("POST", "/api/detect", {"net": "192.168.9.0/24"})[0], 409)
        self.assertEqual(self.js("POST", "/api/detect", {"stop": True})[0], 200); end = time.time() + 5
        while self.app.detect.on and time.time() < end: time.sleep(.01)
        self.assertFalse(self.app.detect.on)


if __name__ == "__main__":
    unittest.main()
