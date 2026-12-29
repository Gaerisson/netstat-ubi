"""FRP et Portainer : lecture seule, sans jamais garder un secret."""
import base64, json, unittest
from app.net import code
from app.modules.frp import Frp
from app.modules.portainer import Portainer
from tests.test_modules import Base
from tests import test_server

INFO = {"version": "0.61.0", "bindPort": 7000, "vhostHTTPPort": 80, "vhostHTTPSPort": 443, "tlsForce": True, "subdomainHost": "site.example",
        "totalTrafficIn": 1000, "totalTrafficOut": 5000, "curConns": 3, "clientCounts": 2, "proxyTypeCount": {"tcp": 1, "http": 1}}
TCP = [{"name": "maison.ssh", "conf": {"remotePort": 6022, "transport": {}, "loadBalancer": {"groupKey": "tres-secret"}}, "clientVersion": "0.61.0",
        "todayTrafficIn": 10, "todayTrafficOut": 20, "curConns": 1, "lastStartTime": "12-28 08:00:00", "lastCloseTime": "", "status": "online"},
       {"name": "vieux", "conf": None, "todayTrafficIn": 0, "todayTrafficOut": 0, "curConns": 0, "lastStartTime": "", "lastCloseTime": "12-27 10:00:00", "status": "offline"}]
HTTP = [{"name": "site", "conf": {"customDomains": ["a.example"], "subdomain": "b", "httpPassword": "tres-secret", "httpUser": "bob"}, "status": "online"}]


class TestFrp(Base):
    def frp(self, pages, user="admin", password="motdepasse"):
        def f(m, p, h, b):
            self.assertEqual(m, "GET")
            if password and h.get("Authorization") != "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode():
                return 401, {}, []
            r = pages.get(p, (404, {}))
            return (*r, []) if isinstance(r, tuple) else (200, r, [])
        return self.close(Frp(self.web(f), user, password))

    def test_a_server_and_what_it_publishes(self):
        x = self.frp({"/api/serverinfo": INFO, "/api/proxy/tcp": {"proxies": TCP}, "/api/proxy/http": {"proxies": HTTP}}); x.poll(); n = x.net
        self.assertEqual((n["role"], n["version"], n["port"], n["clients"], n["conns"], n["rx"], n["tx"], n["tls"]), ("server", "0.61.0", 7000, 2, 3, 1000, 5000, True))
        a, b, c = n["proxies"]
        self.assertEqual((a["name"], a["type"], a["on"], a["port"], a["conns"], a["rx"], a["tx"]), ("maison.ssh", "tcp", True, 6022, 1, 10, 20))
        self.assertEqual((b["name"], b["on"], b["domains"]), ("site", True, ["a.example", "b.site.example"]))
        self.assertEqual((c["name"], c["on"], c["port"]), ("vieux", False, 0))
        self.assertNotIn("secret", json.dumps(n)); self.assertNotIn("bob", json.dumps(n))

    def test_the_older_field_names(self):
        old = [{"name": "web", "conf": {"remote_port": 8443, "custom_domains": ["c.example"]}, "status": "online"}]
        x = self.frp({"/api/serverinfo": {"version": "0.50.0", "bind_port": 7000, "total_traffic_in": 5, "client_counts": 1}, "/api/proxy/tcp": {"proxies": old}}); x.poll()
        self.assertEqual((x.net["port"], x.net["rx"], x.net["clients"], x.net["proxies"][0]["port"]), (7000, 5, 1, 8443))

    def test_a_client(self):
        x = self.frp({"/api/status": {"tcp": [{"name": "ssh", "type": "tcp", "status": "running", "err": "", "local_addr": "192.0.2.9:22", "remote_addr": "203.0.113.5:6022"},
                                              {"name": "rdp", "type": "tcp", "status": "start error", "err": "port already used", "local_addr": "192.0.2.8:3389", "remote_addr": ""}]}}); x.poll()
        self.assertEqual(x.net["role"], "client")
        self.assertEqual([(p["name"], p["on"], p["local"], p["remote"], p["error"]) for p in x.net["proxies"]],
                         [("rdp", False, "192.0.2.8:3389", "", "port already used"), ("ssh", True, "192.0.2.9:22", "203.0.113.5:6022", "")])

    def test_wrong_password_and_something_else(self):
        for pages, why in (({"/api/serverinfo": (401, {})}, "auth"), ({}, "http:404"), ({"/api/serverinfo": ["autre"]}, "parse")):
            with self.assertRaises(Exception) as e: self.frp(pages).poll()
            self.assertEqual(code(e.exception), why)


ENVS = [{"Id": 1, "Name": "maison", "Type": 1, "Status": 1, "TLSConfig": {"TLSKey": "tres-secret"}}, {"Id": 2, "Name": "vps", "Type": 2, "Status": 2}, {"Id": 3, "Name": "k8s", "Type": 5, "Status": 1}]
BOXES = [{"Id": "a" * 64, "Names": ["/web"], "Image": "nginx:1", "State": "running", "Status": "Up 3 days (healthy)", "Created": 1700000000,
          "Labels": {"com.docker.compose.project": "site", "traefik.auth": "tres-secret"},
          "Ports": [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}, {"IP": "::", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}, {"PrivatePort": 443, "Type": "tcp"},
                    {"IP": "127.0.0.1", "PrivatePort": 90, "PublicPort": 9090, "Type": "tcp"}]},
         {"Id": "b" * 64, "Names": ["/base"], "Image": "sha256:" + "c" * 64, "State": "exited", "Status": "Exited (1) 2 hours ago", "Created": 1700000000, "Labels": None, "Ports": None},
         {"Id": "d" * 64, "Names": ["/malade"], "Image": "x", "State": "running", "Status": "Up 1 hour (unhealthy)", "Ports": []}]


class TestPortainer(Base):
    def make(self, pages):
        self.asked = []
        def f(m, p, h, b):
            self.assertEqual(m, "GET"); self.asked.append(p)
            if h.get("X-API-Key") != "ptr_cle":
                return 401, {}, []
            r = pages.get(p, (404, {}))
            return (*r, []) if isinstance(r, tuple) else (200, r, [])
        return self.close(Portainer(self.web(f), "ptr_cle"))

    def test_containers_of_every_environment(self):
        x = self.make({"/api/endpoints": ENVS, "/api/status": {"Version": "2.21.4"}, "/api/endpoints/1/docker/containers/json?all=1": BOXES}); x.poll(); n = x.net
        self.assertEqual(n["version"], "2.21.4")
        self.assertEqual([(e["name"], e["on"], e["kind"], e["error"], len(e["containers"])) for e in n["envs"]], [("maison", True, "docker", "", 3), ("vps", False, "docker", "", 0), ("k8s", True, "kubernetes", "", 0)])
        self.assertNotIn("/api/endpoints/2/docker/containers/json?all=1", self.asked)
        base, sick, web = n["envs"][0]["containers"]
        self.assertEqual((web["name"], web["image"], web["state"], web["health"], web["stack"]), ("web", "nginx:1", "running", "healthy", "site"))
        self.assertEqual(web["ports"], [{"port": 8080, "to": 80, "type": "tcp", "local": False}, {"port": 9090, "to": 90, "type": "tcp", "local": True}])
        self.assertEqual((base["state"], base["image"], base["since"]), ("exited", "cccccccccccc", "Exited (1) 2 hours ago"))
        self.assertEqual(sick["health"], "unhealthy")
        self.assertNotIn("secret", json.dumps(n))

    def test_one_silent_environment_does_not_hide_the_others(self):
        x = self.make({"/api/endpoints": [ENVS[0], {**ENVS[1], "Status": 1}], "/api/endpoints/2/docker/containers/json?all=1": BOXES, "/api/endpoints/1/docker/containers/json?all=1": (502, {})}); x.poll()
        self.assertEqual([(e["error"], len(e["containers"])) for e in x.net["envs"]], [("http:502", 0), ("", 3)])
        self.assertEqual(x.net["version"], "")

    def test_the_address_of_each_host_allows_to_open_its_ports(self):
        env = lambda i, **k: {**ENVS[0], "Id": i, "Status": 2, **k}
        x = self.make({"/api/endpoints": [env(1, URL="unix:///var/run/docker.sock", PublicURL=""), env(2, URL="tcp://192.0.2.9:9001"), env(3, URL="tcp://192.0.2.9:9001", PublicURL="https://nas.lan:9443/"),
                                         env(4, URL="", PublicURL="192.0.2.12")]}); x.poll()
        self.assertEqual([e["host"] for e in x.net["envs"]], ["127.0.0.1", "192.0.2.9", "nas.lan", "192.0.2.12"])

    def test_wrong_key(self):
        with self.assertRaises(Exception) as e: self.make({"/api/endpoints": (401, {})}).poll()
        self.assertEqual(code(e.exception), "auth")


class Settings(test_server.Web):
    prepare, until = test_server.Topology.prepare, test_server.Topology.until

    def test_connected_from_the_settings_and_kept_secret(self):
        t = Base(); self.addCleanup(t.doCleanups)
        f = t.web(lambda m, p, h, b: (200, INFO, []) if p == "/api/serverinfo" else (200, {"proxies": TCP}, []) if p.endswith("/tcp") else (404, {}, []))
        p = t.web(lambda m, p, h, b: (200, ENVS[:1] if p == "/api/endpoints" else BOXES, []) if h.get("X-API-Key") == "cle" else (401, {}, []))
        r = self.js("POST", "/api/test", {"src": "frp", "url": f, "user": "a", "password": "b"})[1]
        self.assertEqual((r["ok"], r["info"]["proxies"]), (True, 2))
        r = self.js("POST", "/api/test", {"src": "portainer", "url": p, "key": "cle"})[1]
        self.assertEqual((r["ok"], r["info"]["envs"], r["info"]["containers"]), (True, 1, 3))
        self.assertEqual(self.js("POST", "/api/test", {"src": "portainer", "url": p})[1]["error"], "missing")
        self.app.conf.update({"frp": {"enabled": True, "url": f, "user": "a", "password": "bbb"}, "portainer": {"enabled": True, "url": p, "key": "cle"}})
        c = self.app.conf.public()
        self.assertEqual((c["frp"]["password"], c["portainer"]["key"]), (True, True))
        with self.assertRaises(Exception): self.app.conf.update({"portainer": {"url": "http://192.0.2.7:9000"}})
        self.app.reload()
        self.assertTrue(self.until(lambda: all((self.js("GET", "/api/modules")[1].get(k) or {}).get("net") for k in ("frp", "portainer"))))
