"""FRP et Portainer : lecture, ordres sur clic, sans jamais garder un secret."""
import base64, json, unittest
from app.net import code
from app.modules.frp import Frp
from app.actions import Refus
from app.journal import Deeds
from app.modules.portainer import Portainer, lines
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

    def test_each_docker_host_tells_its_system_once_in_a_while(self):
        info = {"OperatingSystem": "Debian GNU/Linux 12", "KernelVersion": "6.8", "Architecture": "x86_64", "NCPU": 4, "MemTotal": 8000, "ServerVersion": "27.1", "Name": "hote", "Labels": ["secret"]}
        x = self.make({"/api/endpoints": ENVS, "/api/endpoints/1/docker/containers/json?all=1": BOXES, "/api/endpoints/1/docker/info": info}); x.poll(); x.poll()
        self.assertEqual(x.net["envs"][0]["sys"], {"host": "hote", "os": "Debian GNU/Linux 12", "kernel": "6.8", "arch": "x86_64", "cores": 4, "maxmem": 8000, "docker": "27.1"})
        self.assertIsNone(x.net["envs"][1]["sys"])
        self.assertEqual(self.asked.count("/api/endpoints/1/docker/info"), 1)

    def test_an_unknown_system_does_not_hide_the_containers(self):
        x = self.make({"/api/endpoints": ENVS, "/api/endpoints/1/docker/containers/json?all=1": BOXES}); x.poll()
        self.assertEqual((x.net["envs"][0]["sys"], len(x.net["envs"][0]["containers"])), (None, 3))

    def test_one_silent_environment_does_not_hide_the_others(self):
        x = self.make({"/api/endpoints": [ENVS[0], {**ENVS[1], "Status": 1}], "/api/endpoints/2/docker/containers/json?all=1": BOXES, "/api/endpoints/1/docker/containers/json?all=1": (502, {})}); x.poll()
        self.assertEqual([(e["error"], len(e["containers"])) for e in x.net["envs"]], [("http:502", 0), ("", 3)])
        self.assertEqual(x.net["version"], "")

    def test_the_address_of_each_host_allows_to_open_its_ports(self):
        env = lambda i, **k: {**ENVS[0], "Id": i, "Status": 2, **k}
        x = self.make({"/api/endpoints": [env(1, URL="unix:///var/run/docker.sock", PublicURL=""), env(2, URL="tcp://192.0.2.9:9001"), env(3, URL="tcp://192.0.2.9:9001", PublicURL="https://nas.lan:9443/"),
                                         env(4, URL="", PublicURL="192.0.2.12")]}); x.poll()
        self.assertEqual([e["host"] for e in x.net["envs"]], ["127.0.0.1", "192.0.2.9", "nas.lan", "192.0.2.12"])

    def acting(self, answers=None, boxes=BOXES, **k):
        """Portainer qui accepte les ordres : (méthode, chemin) reçus dans self.asked."""
        self.asked = []
        def f(m, p, h, b):
            self.asked.append((m, p))
            if (m, p) in (answers or {}):
                return (*answers[m, p], [])
            return (200, ENVS if p == "/api/endpoints" else boxes, []) if p in ("/api/endpoints", "/api/endpoints/1/docker/containers/json?all=1") else (404, {}, [])
        x = self.close(Portainer(self.web(f), "ptr_cle", **k)); x.poll()
        return x

    def test_start_stop_and_restart(self):
        at = "/api/endpoints/1/docker/containers/"
        x = self.acting({("POST", at + "a" * 12 + "/restart?t=10"): (204, ""), ("POST", at + "b" * 12 + "/start"): (304, ""), ("POST", at + "a" * 12 + "/stop?t=10"): (403, {})})
        self.assertEqual(x.act(1, "a" * 12, "restart"), "web")
        self.assertEqual(x.act(1, "b" * 12, "start"), "base")                      # déjà démarré : rien à dire
        with self.assertRaises(Exception) as e: x.act(1, "a" * 12, "stop")
        self.assertEqual(code(e.exception), "auth")                                # clé en lecture seule

    def test_only_a_known_container_and_a_known_order(self):
        x = self.acting(); self.asked.clear()
        for a in ((1, "f" * 12, "stop"), (2, "a" * 12, "stop"), (1, "a" * 12, "kill"), (1, "../../x", "stop"), ("1", "a" * 12, "stop")):
            with self.assertRaises(KeyError): x.act(*a)
        self.assertEqual(self.asked, [])

    def test_neither_this_tool_nor_portainer_can_be_cut_off(self):
        boxes = [{**BOXES[0], "Image": "ghcr.io/gaerisson/netstat-ubi:stable"}, {**BOXES[2], "Image": "portainer/portainer-ce:lts"}, {**BOXES[1], "Id": "e" * 64}]
        x = self.acting(boxes=boxes, me="e" * 12); self.asked.clear()
        for i, v in (("a", "stop"), ("a", "restart"), ("d", "stop"), ("e", "stop")):
            with self.assertRaises(Refus) as e: x.act(1, i * 12, v)
            self.assertEqual(str(e.exception), "self")
        self.assertEqual(self.asked, [])
        self.assertEqual([c["own"] for c in x.net["envs"][0]["containers"]], ["netstat", "portainer", "netstat"])

    def test_logs_of_a_container(self):
        frame = lambda k, s: bytes([k, 0, 0, 0]) + len(s).to_bytes(4, "big") + s
        raw = frame(1, b"2026-01-02T03:04:05.123456789Z \x1b[32mpret\x1b[0m\n") + frame(2, "2026-01-02T03:04:06.5Z erreur é\n".encode())
        self.assertEqual(lines(raw), [{"at": 1767323045, "err": False, "text": "pret"}, {"at": 1767323046, "err": True, "text": "erreur é"}])
        self.assertEqual(lines(b"2026-01-02T03:04:05Z tty\r\nsans date\r\n"), [{"at": 1767323045, "err": False, "text": "tty"}, {"at": None, "err": False, "text": "sans date"}])
        self.assertEqual((lines(b""), lines(b"\x01\x00\x00\x00\x00\x00\x00\xffcoupe")), ([], [{"at": None, "err": False, "text": "coupe"}]))
        x = self.acting({("GET", "/api/endpoints/1/docker/containers/" + "a" * 12 + "/logs?stdout=1&stderr=1&timestamps=1&tail=300"): (200, "2026-01-02T03:04:05Z bonjour\n")})
        self.assertEqual(x.logs(1, "a" * 12)["lines"][0]["text"], "bonjour")
        with self.assertRaises(KeyError): x.logs(1, "f" * 12)

    def test_an_image_newer_in_its_registry_is_reported(self):
        sha, at = (lambda c: "sha256:" + c * 64), "/api/endpoints/1/docker/"
        boxes = [{**BOXES[0], "ImageID": sha("1")}, {**BOXES[2], "Image": "ghcr.io/x/y:2", "ImageID": sha("2")}, {**BOXES[1], "ImageID": sha("3")},
                 {**BOXES[1], "Id": "e" * 64, "Names": ["/local"], "Image": "maison:1", "ImageID": sha("4")}, {**BOXES[1], "Id": "f" * 64, "Names": ["/fixe"], "Image": "z@" + sha("5"), "ImageID": sha("5")}]
        got = {("GET", at + "images/json"): (200, [{"Id": sha("1"), "RepoDigests": ["nginx@" + sha("a")]}, {"Id": sha("2"), "RepoDigests": ["ghcr.io/x/y@" + sha("b")]}, {"Id": sha("4"), "RepoDigests": None}]),
               ("GET", at + "distribution/nginx:1/json"): (200, {"Descriptor": {"digest": sha("9")}}), ("GET", at + "distribution/ghcr.io/x/y:2/json"): (200, {"Descriptor": {"digest": sha("b")}})}
        x = self.acting(got, boxes)
        self.assertEqual({c["name"]: c["new"] for c in x.net["envs"][0]["containers"]}, {"web": True, "malade": False, "base": None, "local": None, "fixe": None})
        n = sum("distribution" in p for _, p in self.asked); x.poll()
        self.assertEqual((n, sum("distribution" in p for _, p in self.asked)), (2, 2))         # pas redemandé à chaque lecture
        x.again(); x.poll()
        self.assertEqual(sum("distribution" in p for _, p in self.asked), 4)
        off = self.acting(got, boxes, updates=False)
        self.assertEqual((sum("distribution" in p for _, p in self.asked), off.net["envs"][0]["containers"][0]["new"]), (0, None))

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

    def test_orders_need_the_code_and_leave_a_trace(self):
        t = Base(); self.addCleanup(t.doCleanups); got = []
        def f(m, p, h, b):
            if m == "POST": got.append(p)
            return (204, "", []) if m == "POST" else (404, {}, []) if p == "/api/status" else (200, ENVS[:1] if p == "/api/endpoints" else [] if "images" in p else BOXES, []) if "json" in p or p == "/api/endpoints" else (200, "2026-01-02T03:04:05Z bonjour\n", [])
        self.app.conf.update({"portainer": {"enabled": True, "url": t.web(f), "key": "cle"}}); self.app.reload()
        self.assertTrue(self.until(lambda: (self.js("GET", "/api/modules")[1].get("portainer") or {}).get("net")))
        o = {"src": "portainer", "env": 1, "id": "a" * 12}
        for path, b in (("do", {**o, "verb": "stop"}), ("logs", o), ("check", {})):
            self.assertEqual(self.js("POST", "/api/host/" + path, b), (403, {"error": "locked"}), path)
        self.assertEqual(got, [])
        r, _ = self.req("POST", "/api/act/code", {"code": "code-de-test-1"}); ck = r.getheader("Set-Cookie").split(";")[0]
        ask = lambda path, b: self.js("POST", "/api/host/" + path, b, Cookie=ck)
        self.assertEqual(ask("do", {**o, "verb": "stop"})[0], 200)
        self.assertEqual(got, ["/api/endpoints/1/docker/containers/" + "a" * 12 + "/stop?t=10"])
        self.assertEqual(ask("logs", o)[1]["lines"][0]["text"], "bonjour")
        self.assertEqual(ask("check", {})[0], 200)
        self.assertEqual(ask("do", {**o, "verb": "kill"})[0], 400)
        self.assertEqual(ask("do", {**o, "id": 4, "verb": "stop"})[0], 400)
        self.assertEqual(ask("do", {"src": "npm", "kind": "hosts", "id": 1, "verb": "stop"}), (409, {"error": "off"}))
        self.assertEqual(ask("rien", {})[0], 404)
        log = self.js("GET", "/api/modules")[1]["deeds"]
        self.assertEqual([(e["src"], e["verb"], e["name"], e["ok"]) for e in log], [("portainer", "stop", "web", True)])
        self.assertEqual(Deeds(self.app.deeds.path).list()[0]["name"], "web")          # gardé après un redémarrage

    def test_each_service_is_named_hidden_and_sorted_by_hand(self):
        c = self.app.conf
        c.update({"services": {"items": {"c:1:web": {"name": "Site", "icon": "globe", "hidden": True}}, "order": ["npm", "portainer"], "folded": ["proxmox:pve"]}})
        s = c.public()["services"]
        self.assertEqual((s["items"]["c:1:web"], s["order"], s["folded"]), ({"name": "Site", "icon": "globe", "hidden": True}, ["npm", "portainer"], ["proxmox:pve"]))
        c.update({"services": {"items": {"c:1:web": None}}})
        self.assertEqual(c.public()["services"]["items"], {})
        for bad in ({"items": {"c:1:web": {"icon": "<svg>"}}}, {"order": ["a b\n"]}):
            with self.assertRaises(Exception): c.update({"services": bad})
