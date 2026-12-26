"""Modules facultatifs : Uptime Kuma, Proxmox, NPM et NPMplus. Réponses recopiées de leurs formats, valeurs inventées."""
import base64, json, os, ssl, subprocess, tempfile, threading, unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from app.net import Client, HttpError, code
from app.modules.kuma import Kuma, metrics
from app.modules.npm import Npm
from app.modules.proxmox import Proxmox

METRICS = '''# HELP monitor_status Monitor Status (1 = UP, 0= DOWN, 2= PENDING, 3= MAINTENANCE)
# TYPE monitor_status gauge
monitor_status{monitor_id="1",monitor_name="Site, \\"web\\"",monitor_type="http",monitor_url="https://site.example",monitor_hostname="null",monitor_port="null"} 1
monitor_status{monitor_id="2",monitor_name="NAS",monitor_type="ping",monitor_url="https://",monitor_hostname="192.0.2.9",monitor_port="null"} 0
monitor_status{monitor_name="Vieux",monitor_type="port",monitor_url="https://",monitor_hostname="192.0.2.8",monitor_port="22"} 3
monitor_response_time{monitor_id="1",monitor_name="Site, \\"web\\"",monitor_type="http",monitor_url="https://site.example",monitor_hostname="null",monitor_port="null"} 42
monitor_response_time{monitor_id="2",monitor_name="NAS",monitor_type="ping",monitor_url="https://",monitor_hostname="192.0.2.9",monitor_port="null"} -1
monitor_uptime_ratio{monitor_id="1",monitor_name="Site, \\"web\\"",window="1d"} 0.995
monitor_uptime_ratio{monitor_id="1",monitor_name="Site, \\"web\\"",window="30d"} 0.98
monitor_cert_days_remaining{monitor_id="1",monitor_name="Site, \\"web\\"",monitor_type="http"} 61
process_cpu_user_seconds_total 12.5
bizarre{ 3
monitor_response_time{monitor_id="9"} Nan
'''


class Web:
    """Petit serveur dont les réponses viennent de f(méthode, chemin, entêtes, corps) -> (code, corps, entêtes)."""

    def __init__(self, f):
        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                n, out, head = f(self.command, self.path, self.headers, body)
                out = out.encode() if isinstance(out, str) else json.dumps(out).encode()
                self.send_response(n)
                for k, v in head:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = do

            def log_message(self, *a):
                pass
        self.s = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.s.server_port}"
        threading.Thread(target=self.s.serve_forever, daemon=True).start()

    def close(self):
        self.s.shutdown()
        self.s.server_close()


class Base(unittest.TestCase):
    def web(self, f):
        w = Web(f)
        self.addCleanup(w.close)
        return w.url

    def close(self, m):
        self.addCleanup(m.fetch.close)
        return m


class TestCookies(Base):
    def test_the_last_answer_gives_its_cookies(self):
        c = Client(self.web(lambda *a: (200, {}, [("Set-Cookie", "a=s%3Ax.y; Path=/; HttpOnly"), ("Set-Cookie", "b=2")])))
        self.addCleanup(c.close)
        c.send("GET", "/")
        self.assertEqual(c.cookies, {"a": "s%3Ax.y", "b": "2"})


class TestKuma(Base):
    def test_labels_keep_commas_and_quotes_and_odd_lines_are_skipped(self):
        r = metrics(METRICS)
        self.assertEqual(r[0][1]["monitor_name"], 'Site, "web"')
        self.assertNotIn("bizarre", [x[0] for x in r])

    def test_reads_monitors_with_the_key_as_password(self):
        seen = []
        k = self.close(Kuma(self.web(lambda m, p, h, b: (seen.append((p, h["Authorization"])), (200, METRICS, []))[1]), "uk1_abc"))
        k.poll()
        self.assertEqual(seen, [("/metrics", "Basic " + base64.b64encode(b":uk1_abc").decode())])
        a, b, c = k.net["monitors"]
        self.assertEqual((a["name"], a["state"], a["ms"], a["up"], a["cert"], a["target"]), ('Site, "web"', "up", 42, {"1d": 99.5, "30d": 98.0}, 61, "https://site.example"))
        self.assertEqual((b["state"], b["ms"], b["target"]), ("down", None, "192.0.2.9"))
        self.assertEqual((c["state"], c["target"]), ("pause", "192.0.2.8:22"))
        self.assertTrue(c["id"])

    def test_a_page_that_is_not_metrics_is_an_error(self):
        k = self.close(Kuma(self.web(lambda *a: (200, "<html>Uptime Kuma</html>", [])), "k"))
        with self.assertRaises(Exception) as x:
            k.poll()
        self.assertEqual(code(x.exception), "parse")

    def test_no_monitor_yet_is_not_an_error(self):
        k = self.close(Kuma(self.web(lambda *a: (200, "# HELP process_x\nprocess_x 1\n", [])), "k"))
        k.poll()
        self.assertEqual(k.net["monitors"], [])


RES = [
    {"type": "node", "id": "node/pve", "node": "pve", "status": "online", "cpu": .12, "maxcpu": 8, "mem": 4, "maxmem": 16, "disk": 1, "maxdisk": 10, "uptime": 99},
    {"type": "node", "id": "node/off", "node": "off", "status": "offline"},
    {"type": "qemu", "id": "qemu/100", "vmid": 100, "name": "web", "node": "pve", "status": "running", "cpu": .5, "maxcpu": 2, "mem": 1, "maxmem": 2, "disk": 0, "maxdisk": 32, "uptime": 50},
    {"type": "lxc", "id": "lxc/101", "vmid": 101, "name": "dns", "node": "pve", "status": "stopped", "maxcpu": 1, "maxmem": 1, "maxdisk": 8},
    {"type": "qemu", "id": "qemu/900", "vmid": 900, "name": "modele", "node": "pve", "status": "stopped", "template": 1},
    {"type": "storage", "id": "storage/pve/local", "storage": "local", "node": "pve", "status": "available", "disk": 3, "maxdisk": 4, "plugintype": "dir", "shared": 0},
    {"type": "storage", "id": "storage/pve/nas", "storage": "nas", "node": "pve", "status": "available", "disk": 1, "maxdisk": 4, "plugintype": "nfs", "shared": 1},
    {"type": "storage", "id": "storage/two/nas", "storage": "nas", "node": "two", "status": "available", "disk": 1, "maxdisk": 4, "plugintype": "nfs", "shared": 1},
]


class TestProxmox(Base):
    def pve(self, over=None, res=RES):
        self.calls = []

        def f(m, p, h, b):
            self.calls.append(p)
            self.auth = h["Authorization"]
            if over and p in over:
                return over[p], {}, []
            d = {"/api2/json/cluster/resources": res, "/api2/json/nodes/pve/qemu/100/config": {"net0": "virtio=02:00:00:00:00:AA,bridge=vmbr0", "name": "web"},
                 "/api2/json/nodes/pve/lxc/101/config": {"net0": "name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:00:BB,ip=192.0.2.7/24,type=veth"},
                 "/api2/json/cluster/backup-info/not-backed-up": [{"vmid": 101, "type": "lxc", "name": "dns"}],
                 "/api2/json/nodes/pve/tasks?typefilter=vzdump&limit=20": [{"id": "100", "starttime": 1000, "endtime": 1060, "status": "OK"}, {"id": "", "starttime": 900, "endtime": 950, "status": "job errors"},
                                                                          {"id": "", "starttime": 1100}]}.get(p)
            return (200, {"data": d}, []) if d is not None else (404, {}, [])
        return self.close(Proxmox(self.web(f), "lecture@pve!netstat=0000"))

    def test_nodes_guests_storage_and_backups(self):
        p = self.pve()
        p.poll()
        n = p.net
        self.assertEqual(self.auth, "PVEAPIToken=lecture@pve!netstat=0000")
        self.assertEqual([(x["name"], x["on"]) for x in n["nodes"]], [("pve", True), ("off", False)])
        self.assertEqual([(g["id"], g["on"], g["macs"], g["ips"], g["saved"]) for g in n["guests"]],
                         [(100, True, ["02:00:00:00:00:aa"], [], True), (101, False, ["02:00:00:00:00:bb"], ["192.0.2.7"], False)])
        self.assertEqual([s["id"] for s in n["storage"]], ["pve/local", "nas"])          # un stockage partagé ne compte qu'une fois
        self.assertEqual([(b["vmid"], b["ok"]) for b in n["backups"]], [(None, None), (100, True), (None, False)])

    def test_a_token_without_rights_says_so(self):
        p = self.pve(res=[])
        with self.assertRaises(Exception) as x:
            p.poll()
        self.assertEqual(code(x.exception), "rights")

    def test_refused_details_do_not_hide_the_rest(self):
        no = {k: 403 for k in ("/api2/json/nodes/pve/qemu/100/config", "/api2/json/cluster/backup-info/not-backed-up", "/api2/json/nodes/pve/tasks?typefilter=vzdump&limit=20")}
        p = self.pve(no)
        p.poll()
        self.assertEqual([(g["macs"], g["saved"]) for g in p.net["guests"]], [([], None), (["02:00:00:00:00:bb"], None)])
        self.assertIsNone(p.net["backups"])

    def test_addresses_are_not_asked_again_at_each_reading(self):
        p = self.pve()
        p.poll()
        n = len(self.calls)
        p.poll()
        self.assertEqual(self.calls[n:], ["/api2/json/cluster/resources"])


HOSTS = [{"id": 1, "domain_names": ["site.example"], "forward_scheme": "http", "forward_host": "192.0.2.7", "forward_port": 8080, "certificate_id": 3, "ssl_forced": 1, "enabled": 1, "access_list_id": 0,
          "meta": {"nginx_online": True, "nginx_err": None}, "certificate": {"id": 3, "provider": "letsencrypt", "nice_name": "site", "expires_on": "2030-01-02 03:04:05"}},
         {"id": 2, "domain_names": ["b.example", "c.example"], "forward_scheme": "https", "forward_host": "nas", "forward_port": 443, "certificate_id": 0, "ssl_forced": False, "enabled": False, "access_list_id": 4,
          "meta": {"nginx_online": False, "nginx_err": "host not found"}, "certificate": None}]


class TestNpm(Base):
    def npm(self, login, ok=lambda h: h.get("Authorization") == "Bearer jeton", hosts=HOSTS, port=1):
        self.logins = 0

        def f(m, p, h, b):
            if (m, p) == ("POST", "/api/tokens"):
                self.logins += 1
                self.sent = json.loads(b)
                return login()
            return (200, hosts, []) if ok(h) and p == "/api/nginx/proxy-hosts?expand=certificate" else (401, {}, [])
        return self.close(Npm(self.web(f), "lecture@site.example", "secret", port=port))

    def test_npm_with_a_token(self):
        n = self.npm(lambda: (200, {"token": "jeton", "expires": "2030-01-01T00:00:00Z"}, []))
        n.poll()
        n.poll()
        self.assertEqual((self.logins, self.sent), (1, {"identity": "lecture@site.example", "secret": "secret"}))
        a, b = n.net["hosts"]
        self.assertFalse(n.net["plus"])
        self.assertEqual((a["domains"], a["host"], a["port"], a["on"], a["ok"], a["ssl"], a["cert"]["end"]), (["site.example"], "192.0.2.7", 8080, True, True, True, 1893553445))
        self.assertEqual((b["on"], b["ok"], b["err"], b["cert"], b["access"]), (False, False, "host not found", None, True))

    def served(self, shift, name="*.site.example"):
        """Un certificat de six jours servi en HTTPS, que NPM annonce avec « shift » secondes d'écart."""
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        crt, key = os.path.join(d.name, "c.pem"), os.path.join(d.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "6", "-keyout", key, "-out", crt, "-subj", "//CN=demo.test" if os.name == "nt" else "/CN=demo.test"],
                       check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
        end = int(ssl.cert_time_to_seconds(subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", crt], check=True, capture_output=True, text=True).stdout.strip().split("=")[1]))
        ctx, names = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), []
        ctx.load_cert_chain(crt, key); ctx.sni_callback = lambda s, n, c: names.append(n)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, args=(.05,), daemon=True).start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        row = {**HOSTS[0], "domain_names": [name], "certificate": {**HOSTS[0]["certificate"], "expires_on": datetime.fromtimestamp(end + shift, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}}
        n = self.npm(lambda: (200, {"token": "jeton"}, []), hosts=[row, {**row, "id": 5}], port=srv.server_port)
        n.poll(); n.poll()
        return [h["cert"] for h in n.net["hosts"]], end, names

    def test_the_served_certificate_corrects_npm_local_time(self):
        for shift in (3600, -5 * 3600, 0):
            with self.subTest(shift):
                (a, b), end, names = self.served(shift)
                self.assertEqual((a["end"], b["end"], round((a["end"] - a["start"]) / 86400)), (end, end, 6))
                self.assertEqual(names, ["www.site.example"])          # un seul essai par certificat, avec un nom valable

    def test_another_certificate_is_not_mistaken_for_this_one(self):
        (a, _), end, _ = self.served(3 * 86400)
        self.assertEqual((a["end"], a["start"]), (end + 3 * 86400, None))

    def test_without_https_the_announced_date_is_kept(self):
        n = self.npm(lambda: (200, {"token": "jeton"}, []))
        n.poll()
        self.assertEqual((n.net["hosts"][0]["cert"]["end"], n.net["hosts"][0]["cert"]["start"]), (1893553445, None))

    def test_npmplus_with_a_cookie(self):
        n = self.npm(lambda: (200, {"expires": "2030-01-01T00:00:00Z"}, [("Set-Cookie", "__Host-Http-token=s%3Aabc.def; Path=/; Secure; HttpOnly")]),
                     lambda h: h.get("Cookie") == "__Host-Http-token=s%3Aabc.def")
        n.poll()
        self.assertTrue(n.net["plus"])
        self.assertEqual(len(n.net["hosts"]), 2)

    def test_a_lost_session_is_opened_again_once(self):
        live = [True]
        n = self.npm(lambda: (live.__setitem__(0, True), (200, {"token": "jeton"}, []))[1], lambda h: live[0])
        n.poll()
        live[0] = False
        n.poll()
        self.assertEqual(self.logins, 2)

    def test_wrong_password_and_two_factor_have_their_own_reason(self):
        for answer, why in (((400, {"error": {"code": 400}}, []), "auth"), ((200, {"requires_2fa": True, "challenge_token": "x"}, []), "2fa"),
                            ((200, {}, [("Set-Cookie", "__Host-Http-challenge_token=x")]), "2fa"), ((429, {}, []), "http:429")):
            n = self.npm(lambda: answer)
            with self.assertRaises(Exception) as x:
                n.poll()
            self.assertEqual(code(x.exception), why)
            if why in ("auth", "2fa"):
                self.assertEqual(n.retry.failed(x.exception), 600)
