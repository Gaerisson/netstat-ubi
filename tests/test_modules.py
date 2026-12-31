"""Modules facultatifs : Uptime Kuma, Proxmox, NPM et NPMplus. Réponses recopiées de leurs formats, valeurs inventées."""
import base64, json, os, ssl, subprocess, tempfile, threading, unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from app.net import Client, HttpError, code
from app.modules.kuma import Kuma, metrics
from app.modules.exporter import Exporter
from app.modules.npm import Npm
from app.modules.outages import Outages, PAGES, summary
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

    PAGE = {"config": {"slug": "maison", "title": "État de la maison", "description": "x"}, "incident": {"title": "Travaux", "content": "Coupure prévue", "style": "warning"},
            "publicGroupList": [{"id": 7, "name": "Sites", "weight": 1, "monitorList": [{"id": 1, "name": "Site public", "sendUrl": 0, "type": "http"}, {"id": 5, "name": "Neuf", "type": "ping"}]},
                                {"id": 8, "name": "Vide", "weight": 2, "monitorList": []}], "maintenanceList": []}
    BEATS = {"heartbeatList": {"1": [{"status": 0, "time": "2026-12-28 10:00:00.123", "msg": "", "ping": None}, {"status": 1, "time": "2026-12-28 10:01:00", "msg": "", "ping": 41.6}], "5": []},
             "uptimeList": {"1_24": 0.9912}}

    def status(self, seen=None, page=None, beats=None, key="uk1_abc", slug="maison"):
        def f(m, p, h, b):
            if seen is not None:
                seen.append((p, h.get("Authorization")))
            if p == "/metrics":
                return 200, METRICS, []
            return (page or (200, self.PAGE, [])) if p == "/api/status-page/maison" else beats or (200, self.BEATS, [])
        return self.close(Kuma(self.web(f), key, page=slug))

    def test_the_status_page_gives_the_groups_the_bars_and_the_uptime(self):
        seen = []
        k = self.status(seen)
        k.poll()
        p = k.net["page"]
        self.assertEqual((p["title"], p["slug"], p["error"], [g["name"] for g in p["groups"]]), ("État de la maison", "maison", None, ["Sites", "Vide"]))
        a, b = p["groups"][0]["monitors"]
        self.assertEqual((a["id"], a["state"], a["ms"], a["up24"]), ("1", "up", 42, 99.12))
        self.assertEqual(a["beats"], [[0, None, 1798452000], [1, 42, 1798452060]])
        self.assertEqual((b["state"], b["ms"], b["up24"], b["beats"]), ("wait", None, None, []))
        self.assertEqual(p["incidents"], [{"title": "Travaux", "text": "Coupure prévue", "tone": "warning"}])
        k.poll()
        self.assertEqual(len([x for x in seen if "status-page" in x[0]]), 2, "Uptime Kuma garde ces réponses une minute : inutile de redemander avant")

    def test_a_missing_status_page_keeps_the_key_states(self):
        k = self.status(page=(404, {"msg": "Not Found"}, []))
        k.poll()
        self.assertEqual((len(k.net["monitors"]), k.net["page"]["error"], k.net["page"]["groups"]), (3, "nopage", []))

    def test_the_status_page_works_without_a_key(self):
        seen = []
        k = self.status(seen, key="")
        k.poll()
        self.assertNotIn("/metrics", [x[0] for x in seen])
        self.assertEqual([(m["name"], m["state"]) for m in k.net["monitors"]], [("Site public", "up"), ("Neuf", "wait")])
        self.assertEqual({x[1] for x in seen}, {None})
        with self.assertRaises(Exception) as x:
            self.status(key="", page=(404, {}, [])).poll()
        self.assertEqual(code(x.exception), "nopage")

    def test_an_unexpected_status_page_is_told_apart(self):
        for bad in ([], {"config": []}, {"publicGroupList": 3}, "<html>"):
            k = self.status(page=(200, bad, []))
            k.poll()
            self.assertEqual(k.net["page"]["error"], "parse", bad)
        k = self.status(beats=(200, {"heartbeatList": {"1": [3, {"status": "x"}, {"status": 1, "time": "hier"}]}, "uptimeList": []}, []))
        k.poll()
        self.assertEqual(k.net["page"]["groups"][0]["monitors"][0]["beats"], [])

    def test_no_page_asked_no_page_shown(self):
        k = self.status(slug="")
        k.poll()
        self.assertNotIn("page", k.net)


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


WINDOWS = r"""# TYPE windows_os_info gauge
windows_os_info{build_number="26200",installation_type="Client",major_version="10",minor_version="0",product="Windows 11 Pro",revision="7019",version="10.0.26200"} 1
windows_os_hostname{domain="",fqdn="poste",hostname="POSTE"} 1
windows_system_boot_time_timestamp 1.7e+09
windows_system_processes 212
windows_cpu_logical_processor 2
windows_cpu_time_total{core="0,0",mode="idle"} %s
windows_cpu_time_total{core="0,0",mode="user"} %s
windows_memory_physical_total_bytes 1.6e+10
windows_memory_available_bytes 4e+09
windows_logical_disk_size_bytes{volume="C:"} 1000
windows_logical_disk_free_bytes{volume="C:"} 250
windows_logical_disk_size_bytes{volume="HarddiskVolume1"} 100
windows_logical_disk_free_bytes{volume="HarddiskVolume1"} 20
windows_os_reboot_required{reason="windows_update"} 1
"""
LINUX = """node_uname_info{domainname="(none)",machine="x86_64",nodename="serveur",release="6.8.0-45",sysname="Linux",version="#1"} 1
node_os_info{id="debian",name="Debian GNU/Linux",pretty_name="Debian GNU/Linux 12 (bookworm)",version_id="12"} 1
node_boot_time_seconds 1.7e+09
node_procs_running 3
node_cpu_info{cpu="0",model_name="N100"} 1
node_cpu_seconds_total{cpu="0",mode="idle"} 10
node_cpu_seconds_total{cpu="1",mode="idle"} 10
node_cpu_seconds_total{cpu="1",mode="iowait"} 5
node_load1 0.5
node_memory_MemTotal_bytes 1000
node_memory_MemAvailable_bytes 600
node_filesystem_size_bytes{device="/dev/sda1",fstype="ext4",mountpoint="/"} 500
node_filesystem_avail_bytes{device="/dev/sda1",fstype="ext4",mountpoint="/"} 100
node_filesystem_size_bytes{device="/dev/sda1",fstype="ext4",mountpoint="/var/lib/docker"} 500
node_filesystem_avail_bytes{device="/dev/sda1",fstype="ext4",mountpoint="/var/lib/docker"} 100
node_filesystem_size_bytes{device="tmpfs",fstype="tmpfs",mountpoint="/run"} 50
node_filesystem_avail_bytes{device="tmpfs",fstype="tmpfs",mountpoint="/run"} 50
"""


class TestExporter(Base):
    def machine(self, *pages, path=""):
        self.seen, pages = [], list(pages)

        def f(m, p, h, b):
            self.seen.append(p)
            return 200, pages.pop(0) if len(pages) > 1 else pages[0], []
        return self.close(Exporter(self.web(f) + path))

    def test_a_windows_pc_gives_its_system_memory_and_drives(self):
        e = self.machine(WINDOWS % (100, 0), WINDOWS % (115, 5))
        e.poll()
        n = e.net
        self.assertEqual((n["kind"], n["host"], n["os"], n["build"], n["cores"], n["procs"], n["boot"]), ("windows", "POSTE", "Windows 11 Pro", "10.0.26200.7019", 2, 212, 1700000000))
        self.assertEqual((n["maxmem"], n["mem"], n["reboot"]), (16000000000, 12000000000, True))
        self.assertEqual(n["disks"], [{"name": "C:", "used": 750, "total": 1000}])
        self.assertIsNone(n["cpu"])                 # il faut deux lectures
        e.poll()
        self.assertEqual(e.net["cpu"], 0.25)
        self.assertEqual(self.seen, ["/metrics"] * 2)

    def test_the_processor_counter_renamed_in_recent_versions_is_read_too(self):
        new = WINDOWS.replace("windows_cpu_time_total", "windows_cpu_time_seconds_total").replace("windows_memory_available_bytes", "windows_memory_physical_free_bytes")
        e = self.machine(new % (100, 0), new % (110, 10))
        e.poll()
        e.poll()
        self.assertEqual((e.net["cpu"], e.net["mem"]), (0.5, 12000000000))

    def test_a_restarted_counter_gives_no_processor_figure(self):
        e = self.machine(WINDOWS % (100, 50), WINDOWS % (1, 0))
        e.poll()
        e.poll()
        self.assertIsNone(e.net["cpu"])

    def test_a_linux_server_counts_each_real_disk_once(self):
        e = self.machine(LINUX, path="/metrics")
        e.poll()
        n = e.net
        self.assertEqual((n["kind"], n["host"], n["os"], n["build"], n["model"], n["cores"], n["load"]), ("linux", "serveur", "Debian GNU/Linux 12 (bookworm)", "6.8.0-45", "N100", 2, 0.5))
        self.assertEqual((n["mem"], n["maxmem"], n["reboot"], n["procs"]), (400, 1000, False, None))
        self.assertEqual(n["disks"], [{"name": "/", "used": 400, "total": 500}])
        self.assertEqual(self.seen, ["/metrics"])

    def test_the_network_rate_comes_from_two_readings_of_the_real_cards(self):
        w = """windows_net_bytes_received_total{nic="Intel(R) Ethernet"} %d
windows_net_bytes_sent_total{nic="Intel(R) Ethernet"} %d
windows_net_bytes_received_total{nic="Hyper-V Virtual Ethernet Adapter"} 999999
"""
        e = self.machine(WINDOWS % (1, 1) + w % (1000, 0), WINDOWS % (2, 2) + w % (3000, 500), WINDOWS % (3, 3) + w % (10, 10))
        t = iter((100, 110, 120))
        e.clock = lambda: next(t)
        e.poll()
        self.assertEqual((e.net["rx"], e.net["tx"]), (None, None))
        e.poll()
        self.assertEqual((e.net["rx"], e.net["tx"]), (200, 50))
        e.poll()                                    # compteur reparti de zéro
        self.assertEqual((e.net["rx"], e.net["tx"]), (None, None))
        l = """node_network_receive_bytes_total{device="eth0"} %d
node_network_transmit_bytes_total{device="eth0"} 0
""" + "".join(f'node_network_receive_bytes_total{{device="{d}"}} %d\n' for d in ("lo", "docker0", "veth12ab", "vmbr0", "br-9f", "eth0.10", "tap100i0"))
        e = self.machine(LINUX + l % ((0,) * 8), LINUX + l % ((100,) * 8))
        t = iter((0, 10))
        e.clock = lambda: next(t)
        e.poll()
        e.poll()
        self.assertEqual((e.net["rx"], e.net["tx"]), (10, 0))

    def test_temperature_swap_and_failed_services_are_told_when_the_reader_gives_them(self):
        e = self.machine(LINUX + """node_hwmon_temp_celsius{chip="a",sensor="temp1"} 41.5
node_hwmon_temp_celsius{chip="a",sensor="temp2"} 63
node_hwmon_temp_celsius{chip="b",sensor="temp1"} 65261.85
node_memory_SwapTotal_bytes 100
node_memory_SwapFree_bytes 40
node_systemd_unit_state{name="nginx.service",state="failed"} 1
node_systemd_unit_state{name="ssh.service",state="failed"} 0
""")
        e.poll()
        n = e.net
        self.assertEqual((n["temp"], n["swap"], n["maxswap"], n["failed"]), (63, 60, 100, ["nginx.service"]))
        e = self.machine(WINDOWS % (1, 1) + """windows_service_info{name="spooler",display_name="Print Spooler"} 1
windows_service_start_mode{name="spooler",start_mode="auto"} 1
windows_service_state{name="spooler",state="stopped"} 1
windows_service_start_mode{name="fax",start_mode="manual"} 1
windows_service_state{name="fax",state="stopped"} 1
windows_service_start_mode{name="dns",start_mode="auto"} 1
windows_service_state{name="dns",state="stopped"} 0
""")
        e.poll()
        self.assertEqual((e.net["failed"], e.net["temp"], e.net["maxswap"]), (["Print Spooler"], None, None))
        e = self.machine(LINUX)
        e.poll()
        self.assertIsNone(e.net["failed"])          # le lecteur n'en dit rien : ni « tout va bien », ni panne

    def test_the_last_hour_is_kept(self):
        e = self.machine(*[WINDOWS % (i * 3, i) for i in range(1, 200)])
        for _ in range(190):
            e.poll()
        h = e.net["hist"]
        self.assertEqual((len(h), h[-1][1:3]), (180, [0.25, 0.75]))
        self.assertLessEqual(h[0][0], h[-1][0])

    def test_a_page_that_is_not_an_exporter_is_refused(self):
        for page in ("<html>bonjour</html>", 'autre_mesure{a="1"} 3\n'):
            with self.assertRaises(Exception) as x:
                self.machine(page).poll()
            self.assertEqual(code(x.exception), "parse")


class TestProxmox(Base):
    def pve(self, over=None, res=RES):
        self.calls = []

        def f(m, p, h, b):
            self.calls.append(p)
            self.auth = h["Authorization"]
            if over and p in over:
                return (over[p], {}, []) if isinstance(over[p], int) else (200, {"data": over[p]}, [])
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

    def test_nodes_and_guests_tell_their_system(self):
        node = {"cpuinfo": {"model": "N100", "cpus": 4}, "pveversion": "pve-manager/8.2.4/abc", "current-kernel": {"release": "6.8.8-2-pve"}, "loadavg": ["0.40", "0.3", "0.2"]}
        p = self.pve({"/api2/json/nodes/pve/status": node, "/api2/json/nodes/pve/qemu/100/config": {"net0": "virtio=02:00:00:00:00:AA", "ostype": "l26", "agent": "enabled=1,fstrim_cloned_disks=1"},
                      "/api2/json/nodes/pve/qemu/100/agent/get-osinfo": {"result": {"pretty-name": "Ubuntu 24.04 LTS"}},
                      "/api2/json/nodes/pve/lxc/101/config": {"net0": "name=eth0,hwaddr=02:00:00:00:00:BB", "ostype": "debian"}})
        p.poll()
        self.assertEqual([x["sys"] for x in p.net["nodes"]], [{"os": "Proxmox VE 8.2.4", "kernel": "6.8.8-2-pve", "model": "N100", "load": 0.4}, None])
        self.assertEqual([g["os"] for g in p.net["guests"]], ["Ubuntu 24.04 LTS", "Debian"])

    def test_a_silent_guest_agent_leaves_the_declared_system(self):
        p = self.pve({"/api2/json/nodes/pve/qemu/100/config": {"ostype": "win11", "agent": "1"}, "/api2/json/nodes/pve/qemu/100/agent/get-osinfo": 500})
        p.poll()
        self.assertEqual([g["os"] for g in p.net["guests"]], ["Windows 11", ""])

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


class TestOutages(unittest.TestCase):
    """Pages d'état publiques : réponses recopiées de leur format, pannes inventées."""
    INC = {"name": "Messages lents", "impact": "major", "status": "monitoring", "created_at": "2026-12-29T08:05:00.000Z", "started_at": "2026-12-29T08:00:00Z", "shortlink": "https://stspg.io/x"}

    @staticmethod
    def page(level="none", inc=(), comp=(), maint=()):
        return {"page": {"name": "x"}, "status": {"indicator": level, "description": "Texte"}, "components": list(comp), "incidents": list(inc), "scheduled_maintenances": list(maint)}

    def make(self, answers, seen=("discord", "github"), apps=None, pages=None):
        self.asked = []
        def fetch(url):
            self.asked.append(url)
            r = answers.get(url.split("//")[1], self.page())
            if isinstance(r, Exception):
                raise r
            return r
        return Outages(apps or {}, pages or {}, lambda: {k: n + 1 for n, k in enumerate(seen)}, fetch=fetch)

    def rows(self, o):
        o.poll()
        return {r["id"]: r for r in o.net["rows"]}

    def test_a_summary_gives_level_incidents_and_affected_parts(self):
        comp = [{"name": "API", "status": "operational"}, {"name": "Voix", "status": "partial_outage"}, {"name": "Tout", "status": "major_outage", "group": True}]
        r = summary(self.page("major", [self.INC], comp))
        self.assertEqual((r["state"], r["level"], r["text"], r["parts"]), ("major", 2, "Texte", ["Voix"]))
        self.assertEqual(r["incidents"], [{"name": "Messages lents", "since": 1798531200000, "link": "https://stspg.io/x", "impact": "major"}])

    def test_a_dangerous_link_is_dropped(self):
        self.assertEqual(summary(self.page("minor", [{**self.INC, "shortlink": "javascript:alert(1)"}]))["incidents"][0]["link"], "")

    def test_ongoing_maintenance_is_not_an_outage(self):
        r = summary(self.page(maint=[{"name": "Travaux", "status": "in_progress"}, {"name": "Plus tard", "status": "scheduled"}]))
        self.assertEqual((r["state"], r["level"], [i["name"] for i in r["incidents"]]), ("maintenance", 0, ["Travaux"]))

    def test_another_format_is_an_error(self):
        for x in ({}, [], {"status": "ok"}, {"status": {"indicator": "bizarre"}}):
            with self.assertRaises(Exception):
                summary(x)

    def test_only_services_seen_on_the_network_are_asked(self):
        r = self.rows(self.make({}, seen=("discord", "youtube")))
        self.assertEqual(self.asked, ["https://" + PAGES["discord"]])
        self.assertEqual((list(r), r["discord"]["name"], r["discord"]["devices"], r["discord"]["state"]), (["discord"], "Discord", 1, "ok"))

    def test_choices_force_or_silence_a_service(self):
        r = self.rows(self.make({}, apps={"github": {"show": "never"}, "zoom": {"show": "always"}}))
        self.assertEqual((sorted(r), r["zoom"]["devices"]), (["discord", "zoom"], 0))

    def test_a_page_of_ones_own_is_added(self):
        r = self.rows(self.make({"etat.example": self.page("critical")}, seen=(), pages={"a": {"name": "Hébergeur", "url": "https://etat.example"}, "b": {"name": "Vide", "url": ""}}))
        self.assertEqual((list(r), r["page:a"]["name"], r["page:a"]["level"]), (["page:a"], "Hébergeur", 3))

    def test_one_page_down_keeps_its_last_state_and_spares_the_others(self):
        a = {PAGES["discord"]: self.page("major")}
        o = self.make(a); self.rows(o)
        a[PAGES["discord"]] = OSError(); r = self.rows(o)
        self.assertEqual((r["discord"]["state"], r["discord"]["err"], r["github"]["err"]), ("major", "unreachable", None))

    def test_a_page_never_read_has_no_state(self):
        r = self.rows(self.make({PAGES["discord"]: {}}))
        self.assertEqual((r["discord"]["state"], r["discord"]["level"], r["discord"]["err"]), (None, 0, "parse"))

    def test_every_page_down_is_a_source_failure(self):
        o = self.make({PAGES["discord"]: OSError(), PAGES["github"]: OSError()})
        with self.assertRaises(Exception) as x:
            o.poll()
        self.assertEqual(code(x.exception), "unreachable")
        self.assertEqual(len(o.net["rows"]), 2)

    def test_nothing_seen_asks_nothing(self):
        self.assertEqual((self.rows(self.make({}, seen=())), self.asked), ({}, []))


class TestNpm(Base):
    def npm(self, login, ok=lambda h: h.get("Authorization") == "Bearer jeton", hosts=HOSTS, port=1, more=None, probe=None):
        self.logins = 0

        def f(m, p, h, b):
            if (m, p) == ("POST", "/api/tokens"):
                self.logins += 1
                self.sent = json.loads(b)
                return login()
            if ok(h) and p in (more or {}):
                return (*more[p], []) if isinstance(more[p], tuple) else (200, more[p], [])
            return (200, hosts, []) if ok(h) and p == "/api/nginx/proxy-hosts?expand=certificate" else (401, {}, [])
        return self.close(Npm(self.web(f), "lecture@site.example", "secret", port=port, probe=probe or (lambda host, port: 3)))

    MORE = {"/api/nginx/redirection-hosts": [{"id": 1, "domain_names": ["vieux.example"], "forward_http_code": 301, "forward_scheme": "https", "forward_domain_name": "site.example", "preserve_path": 1, "ssl_forced": 1, "enabled": 1, "certificate_id": 7, "meta": {"nginx_online": True}}],
            "/api/nginx/streams": [{"id": 2, "incoming_port": 25565, "forwarding_host": "192.0.2.9", "forwarding_port": 25566, "tcp_forwarding": 1, "udp_forwarding": 0, "enabled": 1, "certificate_id": 0, "meta": {}}],
            "/api/nginx/dead-hosts": [{"id": 3, "domain_names": ["rien.example"], "enabled": 0, "certificate_id": 0, "meta": {}}],
            "/api/nginx/access-lists": [{"id": 4, "name": "Famille", "satisfy_any": 1, "pass_auth": 0, "items": [{"username": "alice", "password": "tres-secret"}], "clients": [{"address": "192.0.2.0/24"}]}],
            "/api/nginx/certificates": [{"id": 7, "nice_name": "vieux.example", "provider": "letsencrypt", "domain_names": ["vieux.example"], "expires_on": "2030-01-01 02:04:05", "meta": {"dns_provider_credentials": "jeton-tres-secret"}}]}

    def test_everything_npm_publishes_without_its_secrets(self):
        n = self.npm(lambda: (200, {"token": "jeton"}, []), more=self.MORE, hosts=[{**HOSTS[0], "access_list_id": 4}])
        n.poll()
        r, s, d = n.net["redirects"][0], n.net["streams"][0], n.net["dead"][0]
        self.assertEqual((r["domains"], r["to"], r["code"], r["path"], r["on"], r["ok"], r["cert"]["name"]), (["vieux.example"], "https://site.example", 301, True, True, True, "vieux.example"))
        self.assertEqual((s["port"], s["host"], s["to"], s["tcp"], s["udp"], s["on"], s["cert"]), (25565, "192.0.2.9", 25566, True, False, True, None))
        self.assertEqual((d["domains"], d["on"]), (["rien.example"], False))
        self.assertEqual(n.net["lists"], [{"id": 4, "name": "Famille", "any": True, "auth": False, "hosts": ["site.example"]}])
        self.assertEqual([(c["id"], c["name"], c["by"], c["domains"], c["used"]) for c in n.net["certs"]], [(7, "vieux.example", "letsencrypt", ["vieux.example"], 1)])
        self.assertEqual((n.net["hosts"][0]["list"], n.net["miss"]), ("Famille", {}))
        self.assertNotIn("secret", json.dumps(n.net)); self.assertNotIn("alice", json.dumps(n.net))

    def test_a_domain_is_suspended_and_resumed(self):
        got, tok = [], ["jeton"]
        def f(m, p, h, b):
            if p == "/api/tokens":
                tok.append("jeton%d" % len(tok)); return 200, {"token": tok[-1]}, []
            if h.get("Authorization") != "Bearer " + tok[-1]:
                return 401, {}, []
            if m == "POST":
                got.append(p); return 200, True, []
            return (200, HOSTS, []) if "proxy-hosts" in p else (200, self.MORE.get(p, []), [])
        n = self.close(Npm(self.web(f), "a@site.example", "secret", port=1, probe=lambda *a: 3)); n.poll()
        i = HOSTS[0]["id"]
        self.assertEqual(n.act("hosts", i, "stop"), n.net["hosts"][0]["domains"][0])
        tok.append("perime")                                                    # session finie entre-temps
        self.assertEqual((n.act("streams", 2, "stop"), n.act("dead", 3, "start"), n.act("redirects", 1, "stop")), (":25565", "rien.example", "vieux.example"))
        self.assertEqual(got, [f"/api/nginx/proxy-hosts/{i}/disable", "/api/nginx/streams/2/disable", "/api/nginx/dead-hosts/3/enable", "/api/nginx/redirection-hosts/1/disable"])
        for a in (("hosts", 999, "stop"), ("lists", 4, "stop"), ("certs", 7, "stop"), ("hosts", i, "restart"), ("hosts", "1/../2", "stop")):
            with self.assertRaises(KeyError): n.act(*a)
        self.assertEqual(len(got), 4)

    def test_a_restricted_account_still_shows_what_it_may_see(self):
        n = self.npm(lambda: (200, {"token": "jeton"}, []), more={**self.MORE, "/api/nginx/streams": (403, {}), "/api/nginx/certificates": (200, {"pas": "une liste"})})
        n.poll()
        self.assertEqual((n.net["miss"], n.net["streams"], n.net["certs"], len(n.net["hosts"]), len(n.net["redirects"])), ({"streams": "auth", "certs": "parse"}, [], [], 2, 1))

    def test_the_state_of_each_published_service(self):
        seen = []
        def probe(host, port):
            seen.append((host, port))
            if port == 25566:
                raise ConnectionRefusedError()
            if port == 81:
                raise OSError(11001, "getaddrinfo failed")
            return 4
        one = lambda i, h, p, on=1: {**HOSTS[0], "id": i, "forward_host": h, "forward_port": p, "enabled": on}
        n = self.npm(lambda: (200, {"token": "jeton"}, []), more=self.MORE, probe=probe, hosts=[one(1, "127.0.0.1", 8080), one(2, "localhost", 8080), one(3, "conteneur", 81), one(4, "192.0.2.8", 80, 0)])
        n.poll()
        self.assertEqual([(h["up"], h["ms"]) for h in n.net["hosts"]], [(True, 4), (True, 4), (None, None), (None, None)])
        self.assertEqual((n.net["streams"][0]["up"], n.net["hosts"][0]["at"]), (False, n.host))
        self.assertEqual(sorted(seen), sorted({(n.host, 8080), ("conteneur", 81), ("192.0.2.9", 25566)}))   # une seule fois par service, jamais ceux qui sont éteints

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
